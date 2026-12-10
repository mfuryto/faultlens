"""Correlate native dockerd upstream failures with retained replica reports."""
from collections import defaultdict
from dataclasses import replace
import ipaddress
import json
import re

from . import docker_network_archive as archive
from .docker_network_history import LOOKBACK_US, collect as collect_network_history, endpoint_candidates, gap
from .journal import CONTAINER_ID, DOCKERD_EXECUTABLES, entries, evidence_record, reject_constant, unique_object

FAILURE = '[resolver] failed to query external DNS server'
EMBEDDED = '127.0.0.11'
WINDOW_US = 15_000_000
MAX_ATTEMPTS = 8
TOKEN = re.compile(r'([A-Za-z][A-Za-z0-9_-]*)=("(?:[^"\\]|\\.)*"|[^\s"]+)(?: +|$)')
QUESTION = re.compile(r';([A-Za-z0-9_][A-Za-z0-9_.-]{0,252})\s+IN\s+([A-Z][A-Z0-9]{0,15})')


def socket_endpoint(value):
    if not isinstance(value, str):
        return None
    protocol, _, endpoint = value.partition(':')
    host, _, port = endpoint.rpartition(':')
    if protocol not in {'udp', 'tcp'} or not re.fullmatch(r'[1-9][0-9]{0,4}', port) or int(port) > 65535 or '%' in host:
        return None
    try:
        if host.startswith('[') and host.endswith(']'):
            host = host[1:-1]
        address = ipaddress.ip_address(host)
        if address.is_unspecified or address.is_multicast:
            return None
        return {'protocol': protocol, 'address': str(address), 'port': int(port)}
    except ValueError:
        return None


def daemon_fields(message):
    if not isinstance(message, str) or FAILURE not in message or len(message) > 4096:
        return {}
    try:
        if message.startswith('{'):
            data = json.loads(message, object_pairs_hook=unique_object, parse_constant=reject_constant)
            return data if isinstance(data, dict) else {}
        fields = {}
        position = 0
        while position < len(message):
            match = TOKEN.match(message, position)
            if not match or match[1] in fields:
                return {}
            key, value = match.groups()
            fields[key] = json.loads(value) if value.startswith('"') else value
            position = match.end()
        return fields
    except (ValueError, RecursionError):
        return {}


def upstream_event(record):
    meta = record['metadata']
    container = record.get('container_fields', {})
    if ((meta['transport'], meta['uid'], meta['comm']) != ('stdout', '0', 'dockerd')
            or record.get('unit_metadata', {}).get('_SYSTEMD_UNIT') != 'docker.service'
            or container.get('_EXE') not in DOCKERD_EXECUTABLES
            or any(key.startswith('CONTAINER_') for key in container)
            or not record['analysis_text_available']):
        return None
    fields = daemon_fields(record['message'])
    question = fields.get('question')
    if fields.get('msg') != FAILURE or not isinstance(question, str) or not (name := QUESTION.fullmatch(question)):
        return None
    target, source = (socket_endpoint(fields.get(key)) for key in ('dns-server', 'client-addr'))
    if not target or not source or target['protocol'] != source['protocol']:
        return None
    identities = [fields[key] for key in ('container', 'container-id') if key in fields]
    if any(not isinstance(value, str) or not CONTAINER_ID.fullmatch(value) for value in identities):
        return None
    if len(set(identities)) > 1:
        return None
    scope = {}
    for key in ('network', 'endpoint'):
        values = [fields[name] for name in (f'{key}-id', f'{key}_id') if name in fields]
        if values:
            if any(not isinstance(value, str) or not CONTAINER_ID.fullmatch(value) for value in values) or len(set(values)) != 1:
                scope['invalid'] = True
            else:
                scope[f'{key}_id'] = values[0]
    return {'name': name[1].removesuffix('.').lower(), 'query_type': name[2], 'upstream': target, 'source': source,
            'identifier': identities[0] if identities else None, 'reference': record['reference'],
            **({'network_scope': scope} if scope else {}),
            'message': record['message']}


def eligible(case):
    return case.get('name') and case.get('historical_resolver', {}).get('endpoint', {}).get('address') == EMBEDDED


def nearby(before, after):
    return before['boot_id'] == after['boot_id'] and all(
        0 <= after[key] - before[key] <= WINDOW_US for key in ('monotonic_us', 'realtime_us'))


def comparable_source(row):
    source = row.get('client_socket')
    if not source:
        return None
    addr = ipaddress.ip_address(source['address'])
    if addr.is_loopback or addr.is_link_local or (addr.version == 6 and (addr.scope_id or addr.ipv4_mapped)):
        return None
    return source['protocol'], str(addr)


def correlate(case, attempts, reports, partial):
    row = case['evidence'][0]
    ref, identifier = row['reference'], row['replica']['identifier']
    nearby_attempts = [attempt for attempt in attempts if attempt['identifier'] in (None, identifier)
                       and nearby(attempt['reference'], ref)]
    possible = [attempt for attempt in nearby_attempts
                if attempt.get('network_assignment', {}).get('container_id', identifier) == identifier]
    other_owners = [attempt for attempt in nearby_attempts
                    if attempt.get('network_assignment', {}).get('container_id', identifier) != identifier]
    scoped = [attempt for attempt in possible if attempt['identifier'] == identifier
              and not (attempt.get('network_scope') and attempt.get('network_assignment', {}).get('blocks_address_match'))]
    source = comparable_source(row)
    competitors = any(other['replica']['identifier'] != identifier and comparable_source(other) in (source, None)
                      and (nearby(other['reference'], ref) or nearby(ref, other['reference'])) for other in reports)
    assignments = [attempt for attempt in possible if attempt.get('network_assignment', {}).get('container_id') == identifier]
    matching_source = [attempt for attempt in possible
                       if not attempt.get('network_assignment', {}).get('blocks_address_match')
                       and source == (attempt['source']['protocol'], attempt['source']['address'])]
    if scoped:
        state, candidates = 'Replica ID matched', scoped
        reason = ('Dockerd named the same full container ID and DNS question. These upstream attempts failed. '
                  'The individual DNS transaction remains unverified.')
    elif assignments:
        candidates = assignments
        if any(attempt['network_assignment'].get('journal_ip') for attempt in assignments):
            state = 'Journal Docker IP matched'
            reason = ('A system journal IP observation and Docker events support the replica’s assignment at the attempt. '
                      'The individual DNS transaction remains unverified.')
        elif any(attempt['network_assignment'].get('archive') for attempt in assignments):
            state = 'Archived Docker IP matched'
            reason = ('Archived endpoint observations and Docker events support the IP assignment at the attempt. '
                      'The individual DNS transaction remains unverified.')
        else:
            state = 'Docker IP assignment matched'
            reason = ('The source IP matches this replica’s Docker endpoint and a connect event before the attempt. '
                      'No intervening change was retained. The individual DNS transaction remains unverified.')
    elif matching_source and not competitors:
        state, candidates = 'Likely replica', matching_source
        reason = ('The question, transport and non-loopback source address agree with the replica’s report. '
                  'Docker uses a separate outbound socket, so the transaction and replica attribution remain uncertain.')
    else:
        state, candidates = 'Unknown', possible
        gaps = dict.fromkeys(attempt['network_assignment']['reason'] for attempt in possible
                             if attempt.get('network_assignment', {}).get('blocks_address_match'))
        reason = (' '.join(gaps) if gaps else
                  'Nearby Docker failures match the question, but the journal cannot distinguish the replica.'
                  if competitors and possible else
                  'Nearby Docker failures match the question. Their replica is unverified.' if possible else
                  'The source IP in a matching Docker failure belongs to another recorded replica.' if other_owners else
                  'No matching Docker upstream failure was available in the retained journal.')
    return {'state': state, 'reason': reason, 'attempts': candidates[-MAX_ATTEMPTS:],
            **({'other_ip_owners': other_owners[-MAX_ATTEMPTS:]} if other_owners else {}),
            'partial': partial or len(candidates) > MAX_ATTEMPTS}


def attach(dns, investigations, partitions, coverage, *, runner=None, sources=None, archived=None, lifecycle_reader=None):
    targets = defaultdict(list)
    for case in dns['cases']:
        if eligible(case):
            targets[case['evidence'][0]['reference']['boot_id'], case['name']].append(case)
    if not targets:
        return
    events = {}
    conflicts = set()
    unsupported = False
    scopes = {boot for boot, _ in targets}
    for child in investigations:
        boot = child['selected_boot']['boot_id']
        if boot not in scopes:
            continue
        dedicated, _, skipped = entries(partitions.get(boot, ''), boot)
        unsupported |= bool(skipped)
        for record in (*child['journal_records'], *(evidence_record(item) for item in dedicated)):
            cursor = record['reference']['cursor_sha256']
            if cursor is None:
                continue
            key = boot, cursor
            attempt = upstream_event(record)
            if key in events and events[key] != attempt:
                conflicts.add(key)
            events[key] = attempt
    indexed = defaultdict(list)
    for key, attempt in events.items():
        if attempt and key not in conflicts:
            indexed[key[0], attempt['name']].append(attempt)
    unresolved = [attempt for key, cases in targets.items() for attempt in indexed[key]
                if (attempt.get('network_scope') or (attempt['identifier'] is None
                    and comparable_source({'client_socket': attempt['source']})))
                and any(nearby(attempt['reference'], case['evidence'][0]['reference']) for case in cases)]
    network_coverage, archive_coverage, history = None, None, None
    lifecycle_coverage, witnesses, references, inventory = None, (), {}, ()
    if unresolved:
        samples, archive_coverage = archive.load() if archived is None else archived
        dns['coverage']['docker_network_archive'] = archive_coverage
        if coverage['state'] != 'not_requested':
            history, network_coverage = collect_network_history(runner, sources, [attempt['reference'] for attempt in unresolved])
            dns['coverage']['docker_network_history'] = network_coverage
        if lifecycle_reader:
            from .docker_event_journal import segments

            journal, source_coverage = lifecycle_reader()
            witnesses, references, inventory, lifecycle_coverage = segments(journal, source_coverage)
            dns['coverage']['docker_lifecycle_journal'] = lifecycle_coverage
        for attempt in unresolved:
            assignment = historical_assignment(samples, history, attempt, witnesses, references, inventory)
            if assignment:
                attempt['network_assignment'] = assignment
    dns['coverage']['docker_dns_events'] = coverage
    partial = dns['partial'] or bool(conflicts) or unsupported or (
        coverage['state'] != 'available' or coverage.get('record_limit_reached'))
    dns['partial'] |= bool(partial)
    for key, cases in targets.items():
        attempts = sorted(indexed[key], key=lambda attempt: attempt['reference']['monotonic_us'])
        reports = [case['evidence'][0] for case in cases]
        for case in cases:
            result = correlate(case, attempts, reports, partial)
            if archive_coverage and any((attempt['identifier'] is None or attempt.get('network_scope')) and nearby(
                    attempt['reference'], case['evidence'][0]['reference']) for attempt in attempts):
                if network_coverage:
                    result['network_coverage'] = network_coverage
                result['archive_coverage'] = archive_coverage
                if lifecycle_coverage is not None:
                    result['lifecycle_coverage'] = lifecycle_coverage
            case['historical_resolver']['upstream'] = result


def historical_assignment(samples, live, attempt, witnesses, references, inventory):
    source, ref = attempt['source']['address'], attempt['reference']
    scope = attempt.get('network_scope', {})
    if scope.get('invalid'):
        return gap('The Docker resolver message contains invalid or conflicting network or endpoint IDs.', blocks=True)
    if scope and not comparable_source({'client_socket': attempt['source']}):
        return gap('The resolver source address cannot identify an independent Docker endpoint.', blocks=True)
    network, endpoint = scope.get('network_id'), scope.get('endpoint_id')
    if endpoint and not network:
        owners = {owner for sample in [*samples, *([live] if live else []), *(row.sample for row in inventory)]
                  if archive.aligned(sample, ref) and abs(sample.observed_us-ref['realtime_us']) <= LOOKBACK_US
                  for owner in sample.owners.get(source, ()) if owner[2] == endpoint}
        networks = {owner[1] for owner in owners}
        if len(networks) != 1:
            return {**gap('The reported Docker endpoint could not be tied to one network for this source IP.', blocks=True),
                    'endpoint_candidates': endpoint_candidates(owners)}
        network, = networks
    if network:
        samples = [sample.in_network(network) for sample in samples]
        live = live.in_network(network) if live else None
        inventory = [replace(row, sample=row.sample.in_network(network)) for row in inventory
                     if any(owner[1] == network for owner in row.sample.owners.get(source, ()))]
    proof = ip_assignment(samples, live, source, ref, witnesses, references, inventory)
    if not scope:
        return proof
    if not proof or not proof.get('container_id'):
        return {**(proof or gap('No recorded Docker assignment verifies the reported network or endpoint at the attempt.')),
                'blocks_address_match': True}
    if ((endpoint and proof['endpoint_id'] != endpoint)
            or (attempt['identifier'] and proof['container_id'] != attempt['identifier'])):
        owner = (proof['container_id'], proof['network_id'], proof['endpoint_id'])
        return {**gap('The recorded Docker owner or endpoint conflicts with the resolver message.', blocks=True),
                'endpoint_candidates': endpoint_candidates([owner])}
    return {**proof, 'resolver_scope': scope}


def ip_assignment(samples, live, source, ref, witnesses, references, inventory):
    saved = archive.assignment(samples, live, source, ref) if samples else None
    current = live.assignment(source, ref) if live else None
    if saved and saved.get('contested'):
        return saved
    journal = archive.journal_assignment(samples, live, source, ref, witnesses, references)
    ip_journal = archive.journal_ip_assignment(samples, live, source, ref, witnesses, references, inventory)
    assignments = [item for item in (ip_journal, saved, current, journal) if item and item['state'] == 'Supported assignment']
    if len({(item['container_id'], item['network_id'], item['endpoint_id']) for item in assignments}) > 1:
        return gap('Docker evidence sources disagree about historical IP ownership.', blocks=True)
    if journal and journal.get('blocks_address_match'):
        return journal
    if ip_journal and ip_journal.get('contested'):
        return ip_journal
    if assignments:
        return assignments[0]
    return ip_journal or (saved if saved and saved['blocks_address_match'] else current or saved)


def detail(upstream, utc):
    result = {'Docker upstream at failure': f"{upstream['state']} · {upstream['reason']}"}
    endpoints = []
    candidates = {}
    for attempt in upstream['attempts']:
        assignment = attempt.get('network_assignment', {})
        if assignment.get('container_id'):
            lookup = utc(attempt['reference']['realtime_us'])
            endpoints.append(f"{lookup} | Network {assignment['network_id']} | Endpoint {assignment['endpoint_id']}")
        for row in assignment.get('endpoint_candidates', ()):
            key = row['container_id'], row['network_id'], row['endpoint_id']
            candidates[key] = f"Container {key[0]} | Network {key[1]} | Endpoint {key[2]}"
    if upstream['attempts']:
        values = []
        for attempt in upstream['attempts']:
            socket = attempt['upstream']
            host = socket['address']
            host = f'[{host}]' if ':' in host else host
            label = f"{host}:{socket['port']}/{socket['protocol']} | {attempt['query_type']} | {utc(attempt['reference']['realtime_us'])}"
            assignment = attempt.get('network_assignment', {})
            if assignment.get('container_id'):
                label += f" | Source {assignment['address']} · Docker connected at {utc(assignment['connect_realtime_us'])}"
                if assignment.get('archive'):
                    label += f" · IP recorded at {utc(assignment['inventory_realtime_us'])}"
                if assignment.get('durable_events'):
                    label += ' · Archived event overlap verified'
                if assignment.get('journal_events'):
                    label += ' · System journal event overlap verified'
                if assignment.get('journal_ip'):
                    label += f" · IP assignment recorded in the system journal for {assignment['container_id']}"
                if assignment.get('release_realtime_us'):
                    label += f" · Docker release at {utc(assignment['release_realtime_us'])}"
            values.append(label)
        label = 'Nearby Docker upstream candidates' if upstream['state'] == 'Unknown' else 'Docker upstream attempts'
        result[label] = values
    if other_owners := upstream.get('other_ip_owners'):
        result['Source IP assigned to another replica'] = [
            f"{attempt['source']['address']} | {attempt['network_assignment']['container_id']} | "
            f"{utc(attempt['reference']['realtime_us'])} | Network {attempt['network_assignment']['network_id']} | "
            f"Endpoint {attempt['network_assignment']['endpoint_id']}" for attempt in other_owners]
    if endpoints:
        result['Docker network and endpoint'] = endpoints
    if candidates:
        result['Candidate Docker endpoints'] = list(candidates.values())[:MAX_ATTEMPTS]
    if upstream['partial']:
        result['Docker upstream coverage'] = 'Incomplete journal coverage. Other upstream attempts may be missing.'
    if upstream['state'] in {'Unknown', 'Likely replica'}:
        gaps = [attempt['network_assignment']['reason'] for attempt in upstream['attempts']
                if attempt.get('network_assignment', {}).get('state') == 'Unknown']
        gaps += [coverage['reason'] for key in ('archive_coverage', 'network_coverage')
                 if (coverage := upstream.get(key)) and coverage.get('reason')]
        if gaps:
            result['Docker network history'] = list(dict.fromkeys(gaps))
    if lifecycle := upstream.get('lifecycle_coverage'):
        gaps = []
        uncertain = upstream['state'] in {'Unknown', 'Likely replica'}
        used = any(assignment.get('journal_events') or assignment.get('journal_ip') for attempt in upstream['attempts']
                   if (assignment := attempt.get('network_assignment')))
        if uncertain and lifecycle['state'] != 'available':
            gaps.append('The Docker lifecycle journal was unavailable within the selected scope.')
        elif uncertain and not lifecycle['witnesses']:
            gaps.append('No supported Docker lifecycle records were retained in the selected system journal.')
        if (uncertain or used) and (lifecycle.get('sequence_gaps') or lifecycle.get('rejected_records')
                                    or lifecycle.get('record_limit_reached')):
            gaps.append('The Docker lifecycle journal has sequence, validation or collection gaps.')
        if uncertain and lifecycle['witnesses']:
            gaps.append('Retained journal events did not establish a complete IP assignment for this attempt.')
            if not lifecycle.get('ip_observations'):
                gaps.append('No compatible Docker IP observations were retained in the journal.')
        if gaps:
            result['System journal coverage'] = gaps
    return result
