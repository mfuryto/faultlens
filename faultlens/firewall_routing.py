"""Bounded, offline Linux policy and route lookup for hypothetical packets."""
import ipaddress

from .firewall_marks import MAX_MARK, mark_number


ROUTE_TABLES = {'255': 'local', '254': 'main', '253': 'default'}
REJECTIONS = ('blackhole', 'unreachable', 'prohibit')
RULE_FIELDS = {
    'priority', 'table', 'protocol', 'action', 'suppress_prefixlen', 'not', 'nop',
    'src', 'srclen', 'dst', 'dstlen', 'iif', 'iif_detached', 'ipproto',
    'fwmark', 'fwmask', 'sport', 'sport_start', 'sport_end', 'dport', 'dport_start', 'dport_end',
}


def table_name(value):
    return ROUTE_TABLES.get(str(value), str(value))


def table_lookup(result, table, matches):
    if not matches:
        return None
    if any({'from', 'src', 'tos', 'dsfield'} & row.keys() for _, row, _ in matches):
        return {**result, 'reason': 'A matching route has selectors outside the destination-only lookup.'}
    if any(type(metric) is not int or metric < 0 for (_, metric), _, _ in matches):
        return {**result, 'reason': 'A matching route has an unsupported metric.'}
    best = min(rank for rank, _, _ in matches)
    selected = [(row, prefix) for rank, row, prefix in matches if rank == best]
    if len(selected) != 1:
        return {**result, 'reason': f'Equal-ranked routes in table {table} leave the next hop uncertain.'}
    row, prefix = selected[0]
    kind = row.get('type', 'unicast')
    if kind == 'throw':
        return None
    result = {**result, 'table': table, 'prefix': prefix}
    if kind in REJECTIONS:
        return {**result, 'state': 'Blocked', 'reason': f'The selected route is {kind}.'}
    if kind in ('local', 'broadcast', 'multicast'):
        return {**result, 'state': 'Local', 'route_type': kind,
                'reason': f'The selected route has type {kind}.'}
    if (kind != 'unicast' or not row.get('dev') or row.get('nexthops') or
            {'nhid', 'encap', 'via'} & row.keys() or
            row.get('flags') not in (None, [], ['onlink'])):
        return {**result, 'reason': 'The selected route has an unresolved next hop or unsupported attributes.'}
    return {**result, 'state': 'Candidate', 'interface': row['dev'],
            'gateway': row.get('gateway'), 'reason': 'Route selected from the captured local tables.'}


def prefix_match(rule, key, endpoint, family):
    prefix = rule.get(key, 'all')
    length = rule.get(key + 'len')
    if prefix == 'all' and length is None:
        return True
    if prefix == '0':
        prefix = '0.0.0.0' if family == 4 else '::'
    if length is not None:
        prefix = f'{prefix}/{length}'
    network = ipaddress.ip_network(prefix, strict=False)
    if network.version != family:
        raise ValueError('Wrong policy prefix family')
    if network.prefixlen == 0:
        return True
    return None if endpoint is None else ipaddress.ip_address(endpoint) in network


def port_match(rule, key, port):
    if key + '_mask' in rule:
        return None
    start, end = rule.get(key + '_start'), rule.get(key + '_end')
    if start is None and end is None and key not in rule:
        return True
    if key in rule:
        start = end = rule[key]
    if type(start) is not int or type(end) is not int or not 0 <= start <= end <= 65535:
        raise ValueError('Invalid policy port range')
    return None if port is None else start <= port <= end


def fwmark_match(rule, mark):
    if 'fwmark' not in rule and 'fwmask' not in rule:
        return True
    expected = mark_number(rule.get('fwmark', 0))
    mask = mark_number(rule.get('fwmask', MAX_MARK))
    if expected is None or mask is None:
        return None
    if mask == 0:
        return True
    return None if mark is None else (mark & mask) == (expected & mask)


def rule_match(rule, packet):
    proto = packet['protocol']
    numeric_proto = {'tcp': '6', 'udp': '17'}.get(proto)
    rule_proto = str(rule.get('ipproto', '0'))
    ingress = packet['interface']
    iif_match = True
    if 'iif_detached' in rule:
        iif_match = False
    elif 'iif' in rule:
        iif_match = None if ingress is None else rule['iif'] == ingress
    try:
        checks = {
            'source address': prefix_match(rule, 'src', packet['source'], packet['family']),
            'destination address': prefix_match(rule, 'dst', packet['destination'], packet['family']),
            'ingress interface': iif_match,
            'IP protocol': True if rule_proto == '0' else (
                None if proto is None else rule_proto in (proto, numeric_proto)),
            'fwmark': fwmark_match(rule, packet.get('mark')),
            'source port': port_match(rule, 'sport', packet['source_port']),
            'destination port': port_match(rule, 'dport', packet['port']),
        }
    except (ValueError, TypeError):
        return None, 'invalid selector'
    inverted = 'not' in rule
    mismatch = False in checks.values()
    if mismatch and not inverted:
        return False, ''
    unknown = rule.keys() - RULE_FIELDS
    if not mismatch:
        unknown |= {name for name, value in checks.items() if value is None}
    if unknown:
        return None, ', '.join(sorted(unknown))
    return mismatch if inverted else True, ''


def policy_lookup(result, tables, rules, packet):
    # A stable sort retains kernel dump order among equal priorities.
    for rule in sorted(rules, key=lambda row: row['priority']):
        matches, gap = rule_match(rule, packet)
        if matches is False:
            continue
        selected = {**result, 'rule_priority': rule['priority']}
        if matches is None:
            return {**selected, 'reason': f'Policy rule may apply; unresolved fields: {gap}.'}
        action = rule.get('action', 'lookup')
        if action in REJECTIONS:
            return {**selected, 'state': 'Blocked', 'reason': f'The matched policy rule is {action}.'}
        if 'nop' in rule:
            continue
        if action != 'lookup' or 'table' not in rule:
            return {**selected, 'reason': 'The matching policy action is unsupported.'}
        table = table_name(rule['table'])
        candidate = table_lookup({**selected, 'table': table}, table, tables.get(table))
        if candidate is None:
            continue
        suppression = rule.get('suppress_prefixlen', -1)
        if type(suppression) is not int or suppression < -1:
            return {**selected, 'reason': 'The policy prefix suppressor is unsupported.'}
        if (candidate['state'] in ('Candidate', 'Local') and
                ipaddress.ip_network(candidate['prefix']).prefixlen <= suppression):
            continue
        return candidate
    return {**result, 'reason': 'No captured policy rule selected a usable route.'}


def route_candidate(sources, packet):
    family, destination = packet['family'], packet['destination']
    result = {'state': 'Unknown', 'destination': destination}
    if destination is None:
        return {**result, 'reason': 'A numeric destination is required.'}
    snapshot = sources.get(f'routes{family}', {})
    if snapshot.get('state') != 'available':
        return {**result, 'reason': 'The local route table snapshot is unavailable.'}
    rules = sources.get(f'rules{family}')
    if rules is not None and rules['state'] != 'available':
        return {**result, 'reason': 'The local policy rule snapshot is unavailable.'}
    endpoint = ipaddress.ip_address(destination)
    tables = {}
    for row in snapshot['data']['rows']:
        prefix = row.get('dst', 'default')
        network = ipaddress.ip_network(
            ('0.0.0.0/0' if family == 4 else '::/0') if prefix == 'default' else prefix, strict=False)
        if endpoint in network:
            table = table_name(row.get('table', 'main'))
            tables.setdefault(table, []).append(((-network.prefixlen, row.get('metric', 0)), row, str(network)))
    if rules is not None:
        return policy_lookup(result, tables, rules['data']['rows'], packet)
    # Older reports lack rule snapshots. Preserve conditional standard lookups.
    order = ('local', 'main', 'default') if family == 4 else ('local', 'main')
    if tables.keys() - set(order):
        return {**result, 'reason': 'A matching policy table exists and routing rules were not captured.'}
    for table in order:
        candidate = table_lookup(result, table, tables.get(table))
        if candidate is not None:
            candidate['reason'] += ' Standard table order assumed for this snapshot without policy rules.'
            return candidate
    return {**result, 'reason': 'No matching route was captured in the standard tables.'}
