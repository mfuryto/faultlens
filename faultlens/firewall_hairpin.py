"""Local topology evidence for forwarded DNAT and possible direct replies."""

import ipaddress

from .firewall_bridge import direct_bridge_path
from .firewall_proxy import proxy_assessment
from .firewall_routing import route_candidate
from .network_context import ethernet_address


def interface_prefixes(sources, interface, family):
    snapshot = sources.get('addresses', {})
    if snapshot.get('state') != 'available':
        return []
    prefixes = []
    for row in snapshot['data']['rows']:
        if row['ifname'] != interface:
            continue
        for item in row.get('addr_info', ()):
            endpoint = ipaddress.ip_address(item['local'])
            if (endpoint.version != family or endpoint.is_unspecified or endpoint.is_multicast
                    or endpoint.is_loopback):
                continue
            unusable = ('tentative', 'dadfailed')
            if set(unusable).intersection(item.get('flags', ())) or any(item.get(flag) for flag in unusable):
                continue
            length = item.get('prefixlen')
            if type(length) is int and 0 < length <= endpoint.max_prefixlen:
                prefixes.append((endpoint, ipaddress.ip_network((endpoint, length), strict=False)))
    return prefixes


def hairpin_path(sources, flow, request, route):
    """Classify the router's evidence without inferring the backend's route table."""
    ingress, egress = flow['interface'], request['egress_interface']
    if (flow['source'] is None or flow['destination'] == request['destination']
            or route['state'] in ('Local', 'Blocked')):
        return None
    family = flow['family']
    client = ipaddress.ip_address(flow['source'])
    backend = ipaddress.ip_address(request['destination'])
    if (client.is_unspecified or client.is_multicast or client.is_loopback
            or backend.is_unspecified or backend.is_multicast or backend.is_loopback):
        return None
    attached = route['state'] == 'Candidate' and not route.get('gateway')
    client_networks = [network for _, network in interface_prefixes(sources, ingress, family)
                       if client in network]
    backend_networks = [network for _, network in interface_prefixes(sources, egress, family)
                        if backend in network]
    result = {'ingress_interface': ingress, 'backend_interface': egress,
              'reply': {'state': 'Not evaluated', 'reason': 'The request did not complete modeled POSTROUTING.'}}
    if bridge := direct_bridge_path(sources, flow, request, route):
        result['bridge_path'] = bridge
    shared = [network for network in backend_networks if client in network]
    if ingress is None:
        if shared and attached:
            network = max(shared, key=lambda prefix: prefix.prefixlen)
            return {**result, 'topology': 'Shared prefix, ingress uncertain', 'shared_prefix': str(network),
                    'reason': f'Both addresses match {network} on {egress}. The request ingress is unspecified.',
                    'snat_requirement': 'SNAT is needed if the backend would otherwise return directly to the client.'}
    elif ingress == egress:
        if shared and attached:
            network = max(shared, key=lambda prefix: prefix.prefixlen)
            return {**result, 'topology': 'Shared on-link prefix', 'shared_prefix': str(network),
                    'reason': f'The client and translated backend share a captured prefix on {egress}.',
                    'snat_requirement': 'SNAT is needed if the backend would otherwise return directly to the client.'}
        return {**result, 'topology': 'Same interface, subnet uncertain',
                'reason': 'Ingress and modeled egress match. A shared on-link prefix is unproven.',
                'snat_requirement': 'The need for SNAT depends on the backend return route.'}
    elif attached and client_networks and backend_networks:
        return {**result, 'topology': 'Separately routed prefixes',
                'reason': 'The client and translated backend match prefixes on different router interfaces.',
                'snat_requirement': 'DNAT alone can work if the backend routes the reply through this router.'}
    if 'backend_routing' in flow or bridge:
        return {**result, 'topology': 'Router topology uncertain',
                'reason': 'The available router prefixes and interfaces leave the topology uncertain.',
                'snat_requirement': 'The need for SNAT depends on the backend return route.'}
    return None


def neighbor_return(sources, flow, route, response, hop):
    snapshot = flow['backend_routing']
    interface = response['backend_route']['interface']
    evidence = {'address': str(hop), 'interface': interface,
                'protocol': 'ARP' if hop.version == 4 else 'NDP'}
    if 'neighbors' not in snapshot:
        return {**response, 'backend_neighbor': {
            **evidence, 'state': 'Unavailable',
            'reason': 'The backend neighbor snapshot is unavailable. Link-layer identity remains uncertain.',
        }}
    path = {key: value for key, value in response.items() if key != 'bypass_tuple'}
    path['backend_ip_path'] = {key: response[key] for key in ('state', 'reason')}

    def finish(state, reason):
        result = {**path, 'state': state, 'reason': reason,
                  'backend_neighbor': {**evidence, 'state': state, 'reason': reason}}
        if state == 'Direct to client':
            result['bypass_tuple'] = response['backend_tuple']
        return result

    entries = [row for row in snapshot['neighbors'] if row['dst'] == str(hop) and row.get('dev') == interface]
    if not entries:
        return finish('Uncertain', 'No captured neighbor entry matches the next hop on the selected backend interface.')
    if len(entries) != 1:
        return finish('Uncertain', 'Multiple neighbor records match the next hop and interface.')
    entry = entries[0]
    mac = ethernet_address(entry.get('lladdr'))
    evidence.update(mac=entry.get('lladdr'), states=entry['state'])
    if 'proxy' in entry and entry['proxy'] is not False:
        return finish('Uncertain', 'The backend record is a local proxy entry. The remote link-layer recipient is unknown.')
    if entry['state'] not in (['REACHABLE'], ['PERMANENT']):
        return finish('Uncertain', 'The neighbor state leaves the link-layer recipient uncertain.')
    if mac is None:
        return finish('Uncertain', 'The neighbor entry lacks a usable unicast Ethernet address.')

    router_mac = None
    addresses = sources.get('addresses', {})
    if route['state'] == 'Candidate' and not route.get('gateway') and addresses.get('state') == 'available':
        links = [row for row in addresses['data']['rows'] if row['ifname'] == route['interface']]
        if len(links) == 1 and links[0].get('link_type') in (None, 'ether'):
            router_mac = ethernet_address(links[0].get('address'))
    client_mac = snapshot.get('client_mac')
    if mac == router_mac == client_mac:
        return finish('Uncertain', 'The captured router MAC and supplied client MAC are identical.')
    if mac == router_mac:
        if response['state'] == 'Direct to client':
            return finish('Via router', 'The client IP resolves to the router MAC on the backend link. '
                          f"This is consistent with proxy {evidence['protocol']}.")
        return finish('Via router', 'The next hop resolves to the router MAC on the backend link.')
    if mac == client_mac and response['state'] == 'Direct to client':
        return finish('Direct to client', 'The next hop resolves to the supplied client MAC. '
                      'The captured binding supports a direct reply.')
    if mac == client_mac:
        return finish('Uncertain', 'The selected gateway resolves to the client MAC. The evidence conflicts.')
    return finish('Uncertain', 'The captured MAC has no match in the available router or client evidence.')


def backend_return(sources, flow, request, route, postrouting):
    snapshot = flow['backend_routing']
    packet = {'source': request['destination'], 'source_port': request['port'],
              'destination': postrouting['source'], 'port': postrouting['port']}
    response = {'state': 'Uncertain', 'backend_tuple': packet}
    if snapshot['address'] != packet['source']:
        return {**response, 'reason': f"The snapshot describes {snapshot['address']}. "
                f"The translated backend is {packet['source']}."}
    family = flow['family']
    evidence = {f'routes{family}': {'state': 'available', 'data': {'rows': snapshot['routes']}}}
    if 'rules' in snapshot:
        evidence[f'rules{family}'] = {'state': 'available', 'data': {'rows': snapshot['rules']}}
    resolved = route_candidate(evidence, {**packet, 'family': family, 'protocol': flow['protocol'],
                                          'interface': 'lo', 'mark': snapshot.get('mark')})
    response.update(backend_route=resolved, standard_rules_assumed='rules' not in snapshot)
    if resolved['state'] == 'Blocked':
        return {**response, 'state': 'Blocked at backend', 'reason': resolved['reason']}
    if resolved.get('route_type') == 'local':
        return {**response, 'state': 'Local to backend', 'reason': 'The backend route keeps the reply on the backend.'}
    if resolved['state'] != 'Candidate' or resolved['interface'] == 'lo':
        return {**response, 'reason': 'The backend lookup leaves the reply path uncertain. ' + resolved['reason']}
    gateway = resolved.get('gateway')
    hop = ipaddress.ip_address(gateway or packet['destination'])
    backend = ipaddress.ip_address(packet['source'])
    addresses = interface_prefixes(sources, route.get('interface'), family)
    # IPv6 routers commonly advertise a link-local gateway for a global prefix.
    scoped_gateway = (family == 6 and hop.is_link_local and any(backend in prefix for _, prefix in addresses))
    if route['state'] == 'Candidate' and not route.get('gateway') and any(
            hop == router and (backend in prefix or scoped_gateway) for router, prefix in addresses):
        response.update(state='Via router',
                        reason=f'The backend next hop {hop} matches a captured router address on the backend link.')
    elif str(hop) == packet['destination'] == flow['source']:
        response.update(state='Direct to client', bypass_tuple=packet,
                        reason='The backend route sends the reply on-link to the client. Reverse DNAT would be bypassed.')
    else:
        response['reason'] = f'The backend selects next hop {hop}. Its path through this router is unproven.'
    return neighbor_return(sources, flow, route, response, hop)


def prefix_return(sources, flow, request, route, postrouting, path):
    source = ipaddress.ip_address(postrouting['source'])
    backend = ipaddress.ip_address(request['destination'])
    if str(source) == flow['source']:
        if 'shared_prefix' in path:
            return {'state': 'Possible direct reply',
                    'reason': 'The client IP is preserved. A direct backend reply would bypass reverse DNAT.',
                    'bypass_tuple': {'source': request['destination'], 'source_port': request['port'],
                                     'destination': str(source), 'port': postrouting['port']}}
        return {'state': 'Uncertain', 'reason': 'The client IP is preserved and the backend return route is unknown.'}
    # Address ownership and adjacency provide evidence for return via this router.
    if route['state'] == 'Candidate' and not route.get('gateway') and any(
            source == router and backend in prefix
            for router, prefix in interface_prefixes(sources, path['backend_interface'], flow['family'])):
        return {'state': 'Router address on backend link',
                'reason': f'Source NAT targets {source}, a captured router address on the backend link. '
                          'The backend route and reply delivery remain unverified.'}
    return {'state': 'Uncertain',
            'reason': f'Source NAT targets {source}. The return through this router remains uncertain.'}


def hairpin_return(sources, flow, request, route, postrouting, path):
    if postrouting is None or postrouting['state'] in ('Blocked', 'Unknown'):
        return {**path, 'reply': {'state': 'Uncertain', 'reason': 'POSTROUTING did not establish a source endpoint.'}}
    if 'backend_routing' in flow:
        response = backend_return(sources, flow, request, route, postrouting)
    else:
        response = prefix_return(sources, flow, request, route, postrouting, path)
    proxy = proxy_assessment(sources, flow, request, route, postrouting, response)
    if proxy is not None:
        path = {**path, 'router_proxy': proxy}
        observed = response.get('backend_neighbor', {}).get('state') in ('Via router', 'Direct to client')
        if (proxy['state'] == 'Eligible' and not observed
                and response['state'] in ('Direct to client', 'Possible direct reply')):
            if response['state'] == 'Direct to client':
                response['backend_ip_path'] = {key: response[key] for key in ('state', 'reason')}
            response.update(state='Uncertain',
                            reason='The router can proxy for the client. The selected link-layer recipient remains uncertain.')
            path['snat_requirement'] = 'SNAT to a router address can explicitly select it as the reply target.'
    bridge = path.get('bridge_path', {})
    blocked = bridge.get('state') == 'Blocked on bridge'
    framing_uncertain = bridge.get('state') == 'Uncertain' and 'framing' in bridge
    if (blocked or framing_uncertain) and response['state'] in ('Direct to client', 'Possible direct reply'):
        response.setdefault('backend_ip_path', {key: response[key] for key in ('state', 'reason')})
        response.pop('bypass_tuple', None)
        reason = ('The captured bridge blocks the direct reply.' if blocked else
                  'The captured VLAN framing leaves the direct reply uncertain.')
        response.update(state='Uncertain', reason=reason + ' A return via this router is unverified.')
        path['snat_requirement'] = 'SNAT to a router address can select it as the reply target. Delivery remains unverified.'
    if response['state'] == 'Direct to client':
        path = {**path, 'snat_requirement': 'The observed direct route needs SNAT to a router address '
                'or a backend route through this router for reverse DNAT.'}
    elif response['state'] == 'Via router' and postrouting['source'] == flow['source']:
        path = {**path, 'snat_requirement': 'The backend evidence selects the router with the client IP preserved.'}
    return {**path, 'reply': response}
