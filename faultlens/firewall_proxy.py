"""Eligibility of the captured Linux router to proxy a hairpin solicitation."""

from .firewall_routing import route_candidate


def enabled(*values):
    if 1 in values:
        return True
    if all(value == 0 for value in values):
        return False
    return None


def proxy_assessment(sources, flow, request, route, postrouting, backend_reply):
    """Evaluate kernel proxy configuration separately from observed backend bindings."""
    client = flow['source']
    if postrouting['source'] != client:
        return None
    backend_route = backend_reply.get('backend_route')
    if backend_route and (backend_route['state'] in ('Blocked', 'Local')
                          or backend_route['state'] == 'Candidate'
                          and backend_route.get('gateway') not in (None, client)):
        return None
    family = flow['family']
    settings = sources.get('proxy_settings')
    entries = sources.get(f'proxy{family}')
    if settings is None and entries is None:
        return None

    interface = route.get('interface')
    evidence = {'protocol': 'ARP' if family == 4 else 'NDP', 'target': client, 'interface': interface}

    def outcome(state, reason):
        return {**evidence, 'state': state, 'reason': reason}

    if route['state'] != 'Candidate' or route.get('gateway') or not interface:
        return outcome('Uncertain', 'The backend-facing router link is uncertain.')
    addresses = sources.get('addresses', {})
    if family == 4 and addresses.get('state') == 'available' and any(
            row['ifname'] == interface and 'NOARP' in row.get('flags', ())
            for row in addresses['data']['rows']):
        return outcome('Ineligible', f'{interface} has ARP disabled.')
    captured = ((settings.get('data') or {}) if settings and settings['state'] == 'available' else {})
    family_settings = captured.get(f'ipv{family}', {})
    global_settings = family_settings.get('all', {})
    link_settings = family_settings.get(interface, {})
    forwarding = enabled(link_settings.get('forwarding'))
    rows = entries['data']['rows'] if entries and entries['state'] == 'available' else None
    explicit = None
    if rows is not None:
        if any(row['dst'] == client and row.get('dev') == interface for row in rows):
            explicit = True
        elif not any(row['dst'] == client and not row.get('dev') for row in rows):
            explicit = False
    evidence.update(forwarding=forwarding, explicit_entry=explicit)
    if forwarding is False:
        return outcome('Ineligible', f'IPv{family} forwarding is disabled on {interface}.')

    def eligible(reason):
        if forwarding is None:
            return outcome('Uncertain', f'Forwarding on {interface} is unavailable in the snapshot.')
        return outcome('Eligible', reason)

    if family == 6:
        proxy_ndp = enabled(global_settings.get('proxy_ndp'), link_settings.get('proxy_ndp'))
        ipv6_disabled = enabled(link_settings.get('disable_ipv6'))
        evidence.update(proxy_ndp=proxy_ndp, ipv6_disabled=ipv6_disabled)
        if ipv6_disabled is True:
            return outcome('Ineligible', f'IPv6 is disabled on {interface}.')
        if proxy_ndp is False:
            return outcome('Ineligible', 'Kernel proxy NDP is disabled for this link.')
        if explicit is False:
            return outcome('Ineligible', 'The captured proxy table has no entry for this client on the backend link.')
        if proxy_ndp and explicit and ipv6_disabled is False:
            return eligible('Enabled proxy NDP and the client entry support a kernel proxy reply.')
        return outcome('Uncertain', 'Kernel proxy NDP needs forwarding, enabled IPv6 and proxy NDP, '
                       'and a client proxy entry on the backend link.')

    arp = enabled(global_settings.get('proxy_arp'), link_settings.get('proxy_arp'))
    pvlan = enabled(global_settings.get('proxy_arp_pvlan'), link_settings.get('proxy_arp_pvlan'))
    evidence.update(proxy_arp=arp, proxy_arp_pvlan=pvlan)
    # ARP routing considers the solicitation, rather than the TCP/UDP reply.
    client_route = route_candidate(sources, {'family': 4, 'destination': client,
                                             'source': request['destination'], 'interface': interface,
                                             'protocol': None, 'source_port': None, 'port': None})
    evidence.update(client_route=client_route, solicitation_source=request['destination'])
    if client_route['state'] in ('Blocked', 'Local'):
        return outcome('Ineligible', 'The modeled ARP lookup selects a local or rejecting route.')
    if client_route['state'] != 'Candidate':
        return outcome('Uncertain', 'The router lookup for the ARP solicitation is uncertain.')
    if client_route['interface'] == interface:
        if request['destination'] == client:
            return outcome('Ineligible', 'The ARP requester and target are the same address.')
        if pvlan is True:
            return eligible('Enabled private-VLAN proxy ARP supports a reply on the same interface.')
        if pvlan is False:
            return outcome('Ineligible', 'The client route uses the solicitation interface. Private-VLAN proxy ARP is disabled.')
        return outcome('Uncertain', 'The client route uses the solicitation interface. The private-VLAN setting is unavailable.')
    if explicit is True:
        return eligible('An explicit proxy ARP entry supports a reply for a client routed through another interface.')
    if arp is False and explicit is False:
        return outcome('Ineligible', 'Automatic proxy ARP is disabled and the captured proxy table has no matching entry.')
    if arp is True:
        ingress_medium = link_settings.get('medium_id')
        egress_medium = family_settings.get(client_route['interface'], {}).get('medium_id')
        evidence.update(ingress_medium=ingress_medium, egress_medium=egress_medium)
        if ingress_medium == 0 or (
                ingress_medium not in (None, -1) and egress_medium not in (None, -1, ingress_medium)):
            return eligible('Enabled proxy ARP and the medium settings support a reply across interfaces.')
        if explicit is False and (ingress_medium == -1 or ingress_medium is not None
                                  and egress_medium in (-1, ingress_medium)):
            return outcome('Ineligible', 'The captured medium settings exclude automatic proxy ARP for this route.')
    return outcome('Uncertain', 'The proxy ARP settings, medium IDs or explicit proxy entry leave eligibility uncertain.')
