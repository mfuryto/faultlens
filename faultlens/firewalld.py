"""Bounded descriptions of retained Firewalld policy and rich-rule replies."""

import ipaddress
import re
import shlex

from .firewall_rules import FIREWALLD_ZONE

MAX_OBJECTS = 8
MAX_RULES = 64
MAX_SERVICES = 16
TOKEN = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}')


class Reply:
    def __init__(self, raw, signature):
        self.tokens = iter(shlex.split(raw))
        if self.take() != signature:
            raise ValueError('Unexpected Firewalld reply signature')

    def take(self):
        token = next(self.tokens, None)
        if token is None or len(token) > 2048 or not (not token or token.isprintable()):
            raise ValueError('Invalid Firewalld reply value')
        return token

    def length(self, limit):
        value = self.take()
        if not re.fullmatch(r'[0-9]{1,3}', value) or int(value) > limit:
            raise ValueError('Unsupported Firewalld reply length')
        return int(value)

    def end(self):
        if next(self.tokens, None) is not None:
            raise ValueError('Trailing Firewalld reply fields')


def policy_names(raw):
    reply = Reply(raw, 'as')
    names = [reply.take() for _ in range(reply.length(64))]
    reply.end()
    if len(set(names)) != len(names) or any(not FIREWALLD_ZONE.fullmatch(name) for name in names):
        raise ValueError('Invalid Firewalld policy names')
    return {'names': sorted(names), 'original': raw}


def active_policies(raw):
    reply = Reply(raw, 'a{sa{sas}}')
    policies = {}
    for _ in range(reply.length(64)):
        name = reply.take()
        if not FIREWALLD_ZONE.fullmatch(name) or name in policies:
            raise ValueError('Invalid active Firewalld policy')
        directions = {}
        for _ in range(reply.length(2)):
            key = reply.take()
            if key not in ('ingress_zones', 'egress_zones') or key in directions:
                raise ValueError('Unknown Firewalld policy direction')
            zones = [reply.take() for _ in range(reply.length(64))]
            if not zones or any(not FIREWALLD_ZONE.fullmatch(zone) for zone in zones):
                raise ValueError('Invalid Firewalld policy zone')
            directions[key] = zones
        if len(directions) != 2:
            raise ValueError('Incomplete Firewalld policy direction')
        policies[name] = directions
    reply.end()
    return {'policies': policies, 'original': raw}


def valid_port(value):
    if not re.fullmatch(r'[0-9]{1,5}(?:-[0-9]{1,5})?', value):
        return False
    numbers = [int(part) for part in value.split('-')]
    return 1 <= numbers[0] <= numbers[-1] <= 65535


def describe_rich_rule(raw):
    """Interpret only complete rules in the supported stateless subset."""
    try:
        tokens = iter(shlex.split(raw))
        if next(tokens, None) != 'rule':
            raise ValueError
        token = next(tokens, None)
        header = {}
        while token and '=' in token:
            key, value = token.split('=', 1)
            if key not in ('family', 'priority') or key in header:
                raise ValueError
            header[key] = value
            token = next(tokens, None)
        family = header.get('family')
        priority = header.get('priority', '0')
        if family not in (None, 'ipv4', 'ipv6') or not re.fullmatch(r'-?[0-9]{1,5}', priority):
            raise ValueError
        priority = int(priority)
        if not -32768 <= priority <= 32767:
            raise ValueError
        conditions = []
        service = None
        destination_match = False
        for side in ('source', 'destination'):
            if token != side:
                continue
            value = next(tokens, '')
            inverted = value in ('not', 'NOT')
            if inverted:
                value = next(tokens, '')
            key, _, address = value.partition('=')
            if key != 'address' or '%' in address:
                raise ValueError
            network = ipaddress.ip_network(address, strict=False)
            if family != f'ipv{network.version}':
                raise ValueError
            conditions.append(f'{side} {"outside" if inverted else "in"} {network}')
            if side == 'destination':
                destination_match = True
            token = next(tokens, None)
        if token in ('service', 'protocol', 'port'):
            element = token
            attrs = {}
            token = next(tokens, None)
            while token and '=' in token:
                key, value = token.split('=', 1)
                if key in attrs:
                    raise ValueError
                attrs[key] = value
                token = next(tokens, None)
            if element == 'service' and set(attrs) == {'name'} and TOKEN.fullmatch(attrs['name']):
                service = attrs['name']
                conditions.append(f"service {service}")
            elif element == 'protocol' and set(attrs) == {'value'} and TOKEN.fullmatch(attrs['value']):
                conditions.append(f"protocol {attrs['value']}")
            elif (element == 'port' and set(attrs) == {'port', 'protocol'} and valid_port(attrs['port'])
                  and attrs['protocol'] in ('tcp', 'udp', 'sctp', 'dccp')):
                conditions.append(f"{attrs['protocol'].upper()} destination port {attrs['port']}")
            else:
                raise ValueError
        logged = token == 'log'
        if logged:
            token = next(tokens, None)
            fields = {}
            while token and '=' in token:
                key, value = token.split('=', 1)
                if key in fields or key not in ('prefix', 'level') or not value.isprintable():
                    raise ValueError
                fields[key] = value
                token = next(tokens, None)
        action = token
        if action == 'reject':
            response = next(tokens, None)
            if response is not None and (not response.startswith('type=') or not TOKEN.fullmatch(response[5:])):
                raise ValueError
        elif action not in ('accept', 'drop') and not (logged and action is None):
            raise ValueError
        if next(tokens, None) is not None:
            raise ValueError
    except ValueError:
        return {'state': 'Unresolved', 'original': raw,
                'meaning': 'This rich rule contains unsupported conditions or actions. Its effect is unverified.'}
    decision = {None: 'Log without a packet verdict', 'accept': 'Accept', 'drop': 'Drop silently',
                'reject': 'Reject with a response'}[action]
    if action is not None and logged:
        decision = 'Log and ' + decision.lower()
    scope = ('IPv4 and IPv6' if family is None else family.upper())
    meaning = f'{decision} if reached and matched ({scope}'
    meaning += ('; ' + '; '.join(conditions) if conditions else '') + ').'
    return {'state': 'Conditional action', 'original': raw, 'family': family, 'priority': priority,
            'conditions': conditions, 'action': action, 'meaning': meaning, 'service': service, 'destination_match': destination_match}


def zone_rich_rules(raw):
    reply = Reply(raw, 'as')
    rules = [describe_rich_rule(reply.take()) for _ in range(reply.length(MAX_RULES))]
    reply.end()
    return {'rich_rules': rules, 'original': raw}


POLICY_TYPES = {'target': 's', 'priority': 'i', 'rich_rules': 'as', 'ingress_zones': 'as',
                'egress_zones': 'as', 'services': 'as', 'protocols': 'as', 'icmp_blocks': 'as',
                'ports': 'a(ss)', 'source_ports': 'a(ss)', 'forward_ports': 'a(ssss)',
                'masquerade': 'b', 'disable': 'b'}


def settings_reply(raw, expected_types):
    reply = Reply(raw, 'a{sv}')
    settings = {}
    for _ in range(reply.length(32)):
        key, signature = reply.take(), reply.take()
        if not TOKEN.fullmatch(key) or key in settings or signature != expected_types.get(key, signature):
            raise ValueError('Invalid Firewalld policy property')
        if signature == 's':
            value = reply.take()
        elif signature == 'i':
            number = reply.take()
            if not re.fullmatch(r'-?[0-9]{1,10}', number) or not -(2**31) <= int(number) < 2**31:
                raise ValueError('Invalid Firewalld policy integer')
            value = int(number)
        elif signature == 'b':
            flag = reply.take()
            if flag not in ('true', 'false'):
                raise ValueError('Invalid Firewalld policy flag')
            value = flag == 'true'
        elif signature in ('as', 'a(ss)', 'a(ssss)'):
            length = reply.length(MAX_RULES)
            value = ([reply.take() for _ in range(length)] if signature == 'as' else
                     [[reply.take() for _ in range(signature.count('s'))] for _ in range(length)])
        elif signature == 'a{ss}':
            value = {}
            for _ in range(reply.length(MAX_RULES)):
                name, item = reply.take(), reply.take()
                if name in value:
                    raise ValueError('Duplicate Firewalld dictionary key')
                value[name] = item
        else:
            raise ValueError('Unsupported Firewalld property type')
        settings[key] = value
    reply.end()
    return settings


def policy_settings(raw):
    settings = settings_reply(raw, POLICY_TYPES)
    target, priority = settings.get('target'), settings.get('priority')
    rich = settings.get('rich_rules', [])
    if (target not in (None, 'CONTINUE', 'ACCEPT', 'REJECT', 'DROP') or
            priority is not None and (type(priority) is not int or not -32768 <= priority <= 32767) or
            not isinstance(rich, list) or any(not isinstance(rule, str) for rule in rich)):
        raise ValueError('Invalid Firewalld policy settings')
    return {'settings': settings, 'rich_rules': [describe_rich_rule(rule) for rule in rich], 'original': raw}

SERVICE_TYPES = {'ports': 'a(ss)', 'source_ports': 'a(ss)', 'protocols': 'as',
                 'destination': 'a{ss}', 'includes': 'as', 'modules': 'as', 'helpers': 'as'}


def service_settings(raw):
    settings = settings_reply(raw, SERVICE_TYPES)
    for key in ('ports', 'source_ports'):
        if any(not valid_port(port) or transport not in ('tcp', 'udp', 'sctp', 'dccp')
               for port, transport in settings.get(key, ())):
            raise ValueError('Invalid Firewalld service port')
    for key in ('includes', 'protocols', 'modules', 'helpers'):
        pattern = FIREWALLD_ZONE if key == 'includes' else TOKEN
        if any(not pattern.fullmatch(name) for name in settings.get(key, ())):
            raise ValueError('Invalid Firewalld service value')
    for family, destination in settings.get('destination', {}).items():
        if '%' in destination or family != f'ipv{ipaddress.ip_network(destination, strict=False).version}':
            raise ValueError('Invalid Firewalld service destination')
    return {'settings': settings, 'original': raw}


def referenced_services(sources):
    names = set()
    for key, source in sources.items():
        if not key.startswith(('firewalld_policy:', 'firewalld_zone:')) or source['data'] is None:
            continue
        detail = source['data']
        names.update(detail.get('settings', {}).get('services', ()))
        names.update(rule['service'] for rule in detail['rich_rules'] if rule.get('service'))
    return sorted(name for name in names if FIREWALLD_ZONE.fullmatch(name))


def describe_service_tree(name, sources, *, family=None, rule_destination=False):
    descriptions = []
    gaps = []
    visited = set()
    capped = False

    def walk(service, path):
        nonlocal capped
        if service in path:
            gaps.append(f'{service}: cyclic service include; effect unresolved.')
            return
        if service in visited:
            return
        if len(visited) >= MAX_SERVICES:
            capped = True
            return
        visited.add(service)
        source = sources.get('firewalld_service:' + service, {})
        settings = (source.get('data') or {}).get('settings')
        if settings is None:
            gaps.append(f'{service}: runtime service definition unavailable.')
            return
        clauses = []
        for key, direction in (('ports', 'destination'), ('source_ports', 'source')):
            clauses.extend(f'{protocol.upper()} {direction} port {port}' for port, protocol in settings.get(key, ()))
        clauses.extend(f'IP protocol {protocol}' for protocol in settings.get('protocols', ()))
        destinations = settings.get('destination', {})
        if destinations:
            if rule_destination:
                gaps.append(f'{service}: both the rich rule and service define a destination; effective scope is unresolved.')
            if family and family not in destinations:
                gaps.append(f'{service}: no service destination for the rich rule family {family}.')
            clauses.append('configured destination families and addresses: ' + ', '.join(f'{family} {value}'
                                                                  for family, value in sorted(destinations.items())))
        descriptions.append(f'{service}: ' + ('; '.join(clauses) if clauses else 'no explicit port or protocol predicates'))
        if settings.get('helpers') or settings.get('modules'):
            gaps.append(f'{service}: connection tracking helpers are configured; related traffic remains unresolved.')
        if settings.keys() - SERVICE_TYPES.keys() - {'version', 'short', 'description'}:
            gaps.append(f'{service}: additional service properties remain uninterpreted.')
        includes = settings.get('includes', ())
        if includes:
            descriptions.append(f'{service}: includes ' + ', '.join(includes) + '.')
        for child in includes:
            walk(child, (*path, service))

    walk(name, ())
    if capped:
        gaps.append('Service include preview limit reached; additional definitions remain unresolved.')
    return descriptions, gaps
