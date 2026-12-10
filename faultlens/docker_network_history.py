"""Bound what retained Docker events can establish about an earlier IP assignment."""
from collections import defaultdict
from dataclasses import dataclass, replace
import ipaddress
import json
import time

from .container_history import DOCKER_LIMIT
from .http_identity import boot_identity
from .journal import CLOCK_MAPPING_TOLERANCE_US, CONTAINER_ID, bounded_structure, reject_constant, unique_object
from .linux import LinuxSources

LOOKBACK_US = 24 * 3600 * 1_000_000
NETWORK_ACTIONS = {'connect', 'disconnect', 'destroy', 'remove', 'update'}
CONTAINER_ACTIONS = {'start', 'stop', 'restart', 'die', 'destroy', 'update'}


def identifier(value):
    return isinstance(value, str) and CONTAINER_ID.fullmatch(value) is not None


def address(value):
    if not isinstance(value, str) or len(value) > 45 or '%' in value:
        raise ValueError('Unsupported address')
    ip = ipaddress.ip_address(value)
    if (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
            or (ip.version == 6 and ip.ipv4_mapped)):
        raise ValueError('Address cannot identify an independent Docker endpoint')
    return str(ip)


def assignments(text):
    data = json.loads(text, object_pairs_hook=unique_object, parse_constant=reject_constant)
    bounded_structure(data)
    if not isinstance(data, list) or len(data) > DOCKER_LIMIT:
        raise ValueError('Unsupported Docker assignment inventory')
    owners, names, sharing = defaultdict(list), defaultdict(set), []
    seen = set()
    for row in data:
        container = row['Id']
        if not identifier(container) or container in seen:
            raise ValueError('Unresolved Docker container identity')
        seen.add(container)
        for name in row.get('Names') or []:
            names[name.removeprefix('/')].add(container)
        mode = row['HostConfig']['NetworkMode']
        if mode.startswith('container:'):
            sharing.append(mode.removeprefix('container:'))
            continue
        for endpoint in ((row['NetworkSettings'] or {}).get('Networks') or {}).values():
            network, endpoint_id = endpoint['NetworkID'], endpoint['EndpointID']
            for field in ('IPAddress', 'GlobalIPv6Address'):
                ip = endpoint.get(field)
                if not ip:
                    continue
                if not identifier(network) or not identifier(endpoint_id):
                    raise ValueError('Unresolved Docker endpoint identity')
                owners[address(ip)].append((container, network, endpoint_id))
    shared = set()
    for reference in sharing:
        containers = names[reference] | {container for container in seen if reference and container.startswith(reference)}
        if len(containers) != 1:
            raise ValueError('Unresolved shared Docker network namespace')
        shared.update(containers)
    return dict(owners), shared


def events(text, since, until):
    lines = text.splitlines()
    if len(lines) > DOCKER_LIMIT:
        raise ValueError('Docker event retention limit reached')
    records = (json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant) for line in lines)
    return event_rows((tuple(row[key] for key in ('TimeNano', 'Type', 'Action', 'ID', 'Container'))
                       for row in records), since, until)


def event_rows(records, since, until):
    values = set()
    for stamp, kind, action, resource, member in records:
        if type(stamp) is not int or not since <= stamp // 1000 <= until:
            raise ValueError('Docker event outside the requested time range')
        if kind == 'network' and action in NETWORK_ACTIONS and identifier(resource):
            if action in {'connect', 'disconnect'} and not identifier(member):
                raise ValueError('Unresolved Docker network event container')
            values.add((stamp, kind, action, resource, member if action in {'connect', 'disconnect'} else ''))
        elif kind == 'container' and action in CONTAINER_ACTIONS and identifier(resource):
            values.add((stamp, kind, action, resource, ''))
        elif kind == 'daemon' and action == 'reload':
            values.add((stamp, kind, action, '', ''))
        else:
            raise ValueError('Unsupported Docker network event')
    return sorted(values)


def capture_clock():
    return time.time_ns() // 1000, time.monotonic_ns() // 1000


@dataclass(frozen=True)
class NetworkHistory:
    boot: str
    observed_us: int
    monotonic_us: int
    owners: dict
    shared: set
    events: list
    since_us: int

    @property
    def reference(self):
        return {'boot_id': self.boot, 'realtime_us': self.observed_us, 'monotonic_us': self.monotonic_us}

    def in_network(self, network_id):
        owners = {ip: [owner for owner in candidates if owner[1] == network_id]
                  for ip, candidates in self.owners.items()}
        return replace(self, owners={ip: candidates for ip, candidates in owners.items() if candidates})

    def changes_since(self, anchor):
        joined, _, _, network, container = anchor
        return [row for row in self.events if row[0] >= joined and row != anchor and (
            row[1] == 'daemon' or
            (row[1] == 'network' and row[3] == network and row[4] in ('', container)) or
            (row[1] == 'container' and row[3] == container))]

    def assignment(self, source, reference):
        stamp = reference['realtime_us']
        if self.boot != reference['boot_id'] or not 0 <= self.observed_us - stamp <= LOOKBACK_US:
            return gap('The Docker IP inventory cannot be placed in the boot and time of this DNS attempt.')
        offset = reference['realtime_us'] - reference['monotonic_us']
        if abs(self.observed_us - self.monotonic_us - offset) > CLOCK_MAPPING_TOLERANCE_US:
            return gap('The journal and Docker clocks do not support a stable time alignment.')
        try:
            candidates = self.owners.get(address(source), ())
        except ValueError:
            return gap('The Docker source address cannot identify an independent endpoint.')
        if not candidates:
            return gap('No current Docker endpoint carries the source IP and its earlier assignment is unknown.')
        if len(candidates) != 1 or candidates[0][0] in self.shared:
            return {**gap('The source IP or network namespace is shared by Docker containers.', blocks=True),
                    'endpoint_candidates': endpoint_candidates(candidates)}
        container, network, endpoint = candidates[0]
        topology = [row for row in self.events if (row[1] == 'daemon' or
                    (row[1] == 'network' and row[3] == network and row[4] in ('', container)))]
        joins = [row for row in topology if row[2] == 'connect' and row[0] // 1000 < stamp]
        if not joins:
            if any(row[2] == 'connect' for row in topology):
                return gap('The known Docker connection was established at or after the DNS attempt.', blocks=True)
            return gap('No retained Docker connect event ties this IP inventory to the time of the attempt.')
        joined = joins[-1][0]
        if joined // 1000 <= offset + CLOCK_MAPPING_TOLERANCE_US:
            return gap('The Docker connection cannot be placed within the journal boot.')
        if any(row[2] != 'start' or row[0] // 1000 >= stamp for row in self.changes_since(joins[-1])):
            return gap('Docker recorded a lifecycle or network change that breaks the historical IP assignment.', blocks=True)
        return {'state': 'Supported assignment', 'container_id': container, 'network_id': network,
                'endpoint_id': endpoint, 'address': source, 'connect_realtime_us': joined // 1000, 'connect_time_nano': joined,
                'inventory_realtime_us': self.observed_us}


def gap(reason, *, blocks=False):
    return {'state': 'Unknown', 'reason': reason, 'blocks_address_match': blocks}


def endpoint_candidates(owners):
    return [dict(zip(('container_id', 'network_id', 'endpoint_id'), owner))
            for owner in sorted(set(owners))[:8]]


def event_endpoints(sample, event):
    stamp, _, action, resource, member = event
    if action not in {'connect', 'start'}:
        return
    container = member if action == 'connect' else resource
    scopes = {network for owners in sample.owners.values() for owner, network, _ in owners
              if owner == container and (action != 'connect' or network == resource)}
    if action == 'start' and any(row[0] > stamp and row[1:4] == ('container', 'start', container) for row in sample.events):
        return
    for network in sorted(scopes):
        scoped = sample.in_network(network)
        for ip, owners in scoped.owners.items():
            if not any(owner[0] == container for owner in owners):
                continue
            proof = scoped.assignment(ip, scoped.reference)
            if proof.get('container_id') != container:
                continue
            anchor = proof['connect_time_nano']
            if (action == 'connect' and anchor == stamp) or (action == 'start' and anchor <= stamp):
                yield ip, container, network, proof['endpoint_id'], anchor


def collect(runner, sources, references=None):
    read_assignments = getattr(runner, 'read_docker_network_assignments', None)
    read_events = getattr(runner, 'read_docker_network_events', None)
    if not read_assignments or not read_events:
        return None, gap('Local Docker network history is unavailable.')
    sources = sources if sources is not None else LinuxSources()
    boot = boot_identity(sources)
    start, _ = capture_clock()
    since = max(0, start - LOOKBACK_US)
    if boot is None or (references is not None and not any(
            ref['boot_id'] == boot and since <= ref['realtime_us'] <= start for ref in references)):
        return None, gap('The attempts are outside the current boot or the 24-hour Docker event lookup.')
    try:
        inventory = read_assignments()
        stamp, mono = capture_clock()
        result = read_events(since, stamp)
        if (inventory.state != 'completed' or inventory.returncode != 0
                or result.state != 'completed' or result.returncode != 0 or boot_identity(sources) != boot):
            return None, gap('Docker IP assignments or the retained network event query were unavailable.')
        owners, shared = assignments(inventory.stdout)
        history = NetworkHistory(boot, stamp, mono, owners, shared, events(result.stdout, since, stamp), since)
    except (OSError, AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return None, gap('Docker network history was malformed, incomplete or exceeded its collection limit.')
    return history, {'state': 'Available', 'scope': 'Current boot · recent Docker event buffer and IP inventory'}
