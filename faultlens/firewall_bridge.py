"""Evaluate the direct path through a captured Linux bridge for hairpin DNAT."""

from .network_context import ethernet_address


def rows(sources, key):
    source = sources.get(key, {})
    return source['data']['rows'] if source.get('state') == 'available' else []


def unique(records, key, value):
    matches = [record for record in records if record.get(key) == value]
    return matches[0] if len(matches) == 1 else {}


def link_info(link):
    info = link.get('linkinfo')
    return info if isinstance(info, dict) else {}


def link_data(link):
    data = link_info(link).get('info_data')
    return data if isinstance(data, dict) else {}


def vlan_id(value):
    return value if type(value) is int and 1 <= value <= 4094 else None


def switch_flag(value):
    if type(value) in (bool, int) and value in (0, 1):
        return bool(value)
    if value in ('on', 'off'):
        return value == 'on'
    return None


def vlan_entries(inventory, interface):
    entries = unique(inventory, 'ifname', interface).get('vlans')
    if not isinstance(entries, list):
        return []
    result = []
    for entry in entries:
        if not isinstance(entry, dict):
            return []
        start = vlan_id(entry.get('vlan'))
        end = vlan_id(entry.get('vlanEnd', start))
        flags = entry.get('flags', [])
        if (start is None or end is None or end < start or not isinstance(flags, list)
                or any(not isinstance(flag, str) for flag in flags)
                or 'PVID' in flags and start != end):
            return []
        result.append((start, end, flags))
    return result


def port_framing(entries, vlan, supplied, learned):
    memberships = [flags for start, end, flags in entries if start <= vlan <= end]
    pvids = [start for start, _, flags in entries if 'PVID' in flags]
    if len(memberships) != 1 or len(pvids) > 1:
        return None
    pvid = pvids[0] if pvids else None
    egress = 'untagged' if 'Egress Untagged' in memberships[0] else vlan
    ingress = supplied
    basis = 'Supplied endpoint framing' if supplied is not None else 'Endpoint framing unknown'
    if ingress is None:
        if pvid == vlan and egress == 'untagged':
            if len(entries) == 1 and entries[0][:2] == (vlan, vlan):
                ingress = 'untagged'
                basis = 'Assumed untagged from the captured access port'
            else:
                basis = 'Native VLAN on a trunk. The PVID admits untagged ingress and the VLAN also admits tagged ingress.'
        elif pvid == vlan:
            basis = 'The FDB VLAN matches the PVID. Tagged and untagged ingress can produce the same entry.'
        elif learned:
            ingress = vlan
            basis = 'Dynamically learned FDB VLAN differs from the PVID or the port has no PVID'
        else:
            basis = 'No usable dynamic FDB learning evidence establishes the ingress tag'
    return {'pvid': pvid, 'ingress': ingress, 'egress': egress, 'basis': basis,
            'supplied': supplied is not None}


def vlan_framing(vlans, layer2, result, learned):
    vlan = result['client_vlan']
    framing = {}
    for side in ('client', 'backend'):
        entries = vlan_entries(vlans, result[f'{side}_port'])
        framing[side] = port_framing(entries, vlan, layer2.get(f'{side}_tag'), learned[side])
    result['framing'] = framing
    asymmetric = []
    for side, endpoint in framing.items():
        if endpoint is None or endpoint['ingress'] is None:
            continue
        ingress = endpoint['ingress']
        if ingress == 'untagged' and endpoint['pvid'] is None:
            return 'Blocked on bridge', f'The {side} sends untagged frames and its port has no PVID.'
        assigned = endpoint['pvid'] if ingress == 'untagged' else ingress
        if assigned != vlan:
            if ingress == 'untagged':
                return 'Blocked on bridge', f'The {side} port assigns untagged traffic to PVID {assigned}, outside VLAN {vlan}.'
            return 'Blocked on bridge', f'The {side} sends VLAN {ingress} tags, outside the modeled VLAN {vlan}.'
        if endpoint['egress'] != ingress:
            output = 'untagged' if endpoint['egress'] == 'untagged' else f'tagged for VLAN {vlan}'
            if endpoint['supplied']:
                return 'Blocked on bridge', f'Frames to the {side} leave the port {output}, conflicting with its modeled framing.'
            asymmetric.append(side)
    if asymmetric:
        sides = ' and '.join(asymmetric)
        return 'Uncertain', f'Ingress and egress use different tags at the {sides} port. Endpoint acceptance is unverified.'
    if any(endpoint is None for endpoint in framing.values()):
        return 'Uncertain', 'The captured VLAN memberships or PVIDs are ambiguous.'
    if any(endpoint['ingress'] is None for endpoint in framing.values()):
        return 'Uncertain', 'The captured trunk or asymmetric VLAN configuration leaves endpoint tagging unverified.'
    return None


def bridge_scope(links, ports, vlans, interface):
    if interface is None:
        return None
    link = unique(links, 'ifname', interface)
    kind = link_info(link).get('info_kind')
    port, vlan, protocol = None, None, None
    if kind == 'vlan':
        data = link_data(link)
        vlan = vlan_id(data.get('id'))
        protocol = data.get('protocol', '802.1Q')
        parent = link.get('link')
        link_index = link.get('link_index')
        link = (unique(links, 'ifname', parent) if isinstance(parent, str) else
                unique(links, 'ifindex', link_index) if type(link_index) is int else {})
    elif kind != 'bridge':
        membership = unique(ports, 'ifname', interface)
        master = membership.get('master')
        link = unique(links, 'ifname', master) if isinstance(master, str) else {}
        port = interface
    if link_info(link).get('info_kind') != 'bridge' or not interface_name(link.get('ifname')):
        return None
    bridge = link['ifname']
    data = link_data(link)
    filtering = switch_flag(data.get('vlan_filtering'))
    if filtering and kind == 'bridge':
        pvids = [start for start, _, flags in vlan_entries(vlans, bridge) if 'PVID' in flags]
        vlan = pvids[0] if len(pvids) == 1 else None
    return {'bridge': bridge, 'port': port, 'vlan': vlan, 'tagged': kind == 'vlan', 'tag_protocol': protocol,
            'uses_pvid': kind == 'bridge', 'filtering': filtering,
            'mst': switch_flag(data.get('mst_enabled')), 'protocol': data.get('vlan_protocol')}


def interface_name(value):
    return isinstance(value, str) and 0 < len(value) <= 15 and value.isprintable()


def endpoint_port(fdb, ports, vlans, scope, mac):
    candidates = {}
    for entry in fdb:
        if ethernet_address(entry.get('mac')) != mac:
            continue
        port = entry.get('ifname')
        if not interface_name(port):
            continue
        membership = unique(ports, 'ifname', port)
        if membership.get('master') != scope['bridge'] or entry.get('master', scope['bridge']) != scope['bridge']:
            continue
        if scope['port'] is not None and port != scope['port']:
            continue
        flags = entry.get('flags', [])
        if (not isinstance(flags, list) or any(flag in flags for flag in ('self', 'locked'))
                or entry.get('state') not in (None, '', 'static', 'reachable')
                or any(entry.get(field) for field in ('deleted', 'inactive', 'dst', 'vni', 'via', 'nhid', 'linkNetNsId'))):
            continue
        vlan = vlan_id(entry.get('vlan'))
        if scope['filtering']:
            if vlan is None or scope['vlan'] not in (None, vlan):
                continue
            if not any(start <= vlan <= end for start, end, _ in vlan_entries(vlans, port)):
                continue
        elif 'vlan' in entry and entry['vlan'] != 0:
            continue
        learned = (entry.get('state') in ('', 'reachable')
                   and not any(flag in flags for flag in ('extern_learn', 'offload', 'added_by_user', 'sticky'))
                   and not entry.get('added_by_user'))
        candidate = (port, vlan)
        candidates[candidate] = candidates.get(candidate, True) and learned
    if len(candidates) != 1:
        return None, None, False
    (port, vlan), learned = next(iter(candidates.items()))
    return port, vlan, learned


def neighbor_mac(snapshot, endpoint, interface, router_macs):
    if snapshot.get('state') != 'available':
        return None, 'The router neighbor snapshot is unavailable.'
    matches = [entry for entry in snapshot['data']['rows']
               if entry['dst'] == endpoint and entry.get('dev') == interface]
    if not matches:
        return None, 'No neighbor entry matches this IP on the selected interface.'
    if len(matches) != 1:
        return None, 'Multiple neighbor entries match this IP and interface.'
    entry = matches[0]
    if 'proxy' in entry and entry['proxy'] is not False:
        return None, 'The matching neighbor entry is a proxy.'
    if entry['state'] not in (['REACHABLE'], ['PERMANENT']):
        return None, 'The matching neighbor entry has an uncertain state (' + (
            ', '.join(entry['state']) or 'unknown') + ').'
    mac = ethernet_address(entry.get('lladdr'))
    if mac is None:
        return None, 'The matching neighbor entry lacks a usable unicast MAC address.'
    if mac in router_macs:
        return None, 'The matching neighbor entry points to a captured router MAC address.'
    return mac, 'The router captured a ' + entry['state'][0].lower() + ' neighbor entry.'


def endpoint_identity(snapshot, endpoint, interface, supplied, router_macs):
    mac, reason = neighbor_mac(snapshot, endpoint, interface, router_macs)
    evidence = {'ip': endpoint, 'interface': interface, 'reason': reason}
    if supplied in router_macs:
        return {**evidence, 'reason': 'The supplied MAC address belongs to a captured router interface.'}
    if supplied and mac and supplied != mac:
        return {**evidence, 'reason': 'The supplied MAC address conflicts with the router neighbor entry.'}
    if supplied:
        return {**evidence, 'mac': supplied, 'source': 'Supplied MAC',
                'reason': reason if mac is None else 'The router neighbor entry agrees with the supplied MAC address.'}
    if mac:
        evidence.update(mac=mac, source='Router neighbor')
    return evidence


def direct_bridge_path(sources, flow, request, route):
    links, ports, vlans, fdb = (rows(sources, key) for key in
                               ('link_details', 'bridge_ports', 'bridge_vlans', 'bridge_fdb'))
    client = bridge_scope(links, ports, vlans, flow['interface'])
    backend = bridge_scope(links, ports, vlans, request['egress_interface'])
    layer2 = flow.get('layer2', {})
    if not (client and backend or layer2):
        return None
    result = {}

    def finish(reason, state='Uncertain'):
        return {**result, 'state': state, 'reason': reason}

    if client is None or backend is None:
        return finish('The router snapshot does not identify a bridge for both routed interfaces.')
    if client['bridge'] != backend['bridge']:
        return finish('The endpoints use different captured bridges. Other links between them are unverified.')
    result['bridge'] = client['bridge']
    if (route['state'] != 'Candidate' or route.get('gateway')
            or route.get('interface') != request['egress_interface']):
        return finish('The route lookup does not establish a directly attached backend.')
    filtering = client['filtering']
    tagged = client['tagged'] or backend['tagged']
    if (filtering is None or tagged and not filtering
            or filtering and client['protocol'] not in (None, '802.1Q')
            or filtering and any((side['tagged'] and side['tag_protocol'] != '802.1Q')
                                 or (side['vlan'] is None and (side['tagged'] or side['uses_pvid']))
                                 for side in (client, backend))):
        return finish('The bridge VLAN filtering or VLAN interface scope cannot be established.')

    routing_mac = flow.get('backend_routing', {}).get('client_mac')
    client_mac = layer2.get('client_mac', routing_mac)
    if routing_mac and routing_mac != client_mac:
        return finish('The supplied client MAC addresses conflict.')
    family = flow['family']
    snapshot = sources.get(f'neighbors{family}', {})
    router_macs = {mac for link in (*links, *rows(sources, 'addresses'))
                   if (mac := ethernet_address(link.get('address'))) is not None}
    result['neighbor_protocol'] = 'ARP' if family == 4 else 'NDP'
    result['client_identity'] = endpoint_identity(snapshot, flow['source'], flow['interface'], client_mac, router_macs)
    result['backend_identity'] = endpoint_identity(snapshot, request['destination'], request['egress_interface'],
                                                   layer2.get('backend_mac'), router_macs)
    client_mac = result['client_identity'].get('mac')
    backend_mac = result['backend_identity'].get('mac')
    if not client_mac or not backend_mac:
        return finish('The endpoint MAC addresses could not both be established from router neighbors or supplied evidence.')
    if client_mac == backend_mac:
        return finish('The client and backend resolve to the same MAC address. Their identities are uncertain.')
    if not fdb or filtering and not vlans:
        return finish('The captured forwarding database or VLAN membership is missing or empty.')
    client_port, client_vlan, client_learned = endpoint_port(fdb, ports, vlans, client, client_mac)
    backend_port, backend_vlan, backend_learned = endpoint_port(fdb, ports, vlans, backend, backend_mac)
    result.update(client_port=client_port, backend_port=backend_port,
                  client_vlan=client_vlan, backend_vlan=backend_vlan)
    if not client_port or not backend_port:
        return finish('The forwarding database and VLAN membership do not locate both MACs on unique bridge ports.')
    if client_port == backend_port:
        return finish('Both MACs appear behind the same bridge port. Switching beyond that port is unobserved.')
    port_rows = [unique(ports, 'ifname', port) for port in (client_port, backend_port)]
    if any(switch_flag(port.get('vlan_tunnel')) for port in port_rows):
        return finish('VLAN tunneling is enabled on a captured port. The direct path is unresolved.')
    if filtering and client_vlan != backend_vlan:
        return finish('The ports place the endpoints in different filtered VLANs.',
                      'Blocked on bridge')
    isolation = [switch_flag(port.get('isolated')) for port in port_rows]
    if isolation == [True, True]:
        return finish('Both endpoint ports are isolated on this bridge.', 'Blocked on bridge')
    if filtering and client['mst']:
        return finish('Multiple spanning trees are enabled and per-VLAN forwarding state is unavailable.')
    states = [port.get('state') for port in port_rows]
    if any(state in ('blocking', 'disabled', 'learning', 'listening') for state in states):
        return finish('A captured bridge port is outside the forwarding state.', 'Blocked on bridge')
    if states != ['forwarding', 'forwarding'] or False not in isolation:
        return finish('The port forwarding or isolation state is incomplete.')
    if any(switch_flag(port.get(flag)) for port in port_rows
           for flag in ('locked', 'neigh_suppress', 'neigh_vlan_suppress')):
        return finish('Bridge authentication or neighbor suppression leaves delivery uncertain.')
    if filtering:
        if problem := vlan_framing(vlans, layer2, result, {'client': client_learned, 'backend': backend_learned}):
            state, reason = problem
            return finish(reason, state)
    elif any(key in layer2 for key in ('client_tag', 'backend_tag')):
        return finish('VLAN filtering is disabled. End-to-end tag handling outside the bridge is unverified.')
    return finish('The captured VLAN, forwarding state and isolation allow direct switching. '
                  'Neighbor resolution and packet delivery remain unverified.', 'Permitted on bridge')
