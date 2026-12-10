"""Interpret retained resolver and service reports without performing lookups."""
import ipaddress
import re
from collections import defaultdict

from .container_metadata import compose_dns_settings
from .container_workload import container_identities
from .docker_dns import EMBEDDED, detail as upstream_detail, socket_endpoint
from .evidence_links import journal_rows
from .journal import DOCKERD_EXECUTABLES, SERVICE_LIFECYCLE, entries, evidence_record
from .http_identity import valid_invocation
from .recorded_cgroups import system_unit

UNIT = 'systemd-resolved.service'
STUBS = {'127.0.0.53', '127.0.0.54'}
WINDOW_US = 60_000_000
MAX_CASES = 32
MAX_DNS_INSPECTIONS = 4
HOST = r'[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,252})'
GO_LOOKUP = re.compile(rf'(?:dial (?:tcp|udp): )?lookup (?P<name>{HOST})'
                       r'(?: on (?P<server>[0-9a-fA-F.:\[\]]{1,48}):53)?: (?P<error>[^\n]{1,256})')
ENDPOINT = r'[0-9a-fA-F.:[\]]{1,48}:[0-9]{1,5}'
GO_TRANSPORT = re.compile(rf'(?:read|write|dial) (?P<protocol>udp|tcp) (?:(?P<source>{ENDPOINT})->)?(?P<peer>{ENDPOINT}): '
                          r'(?:(?:read|write|connect): )?(?P<error>i/o timeout|connection refused)')
CURL = re.compile(rf'curl: \(6\) Could not resolve host: ({HOST})')
GETADDRINFO = re.compile(rf'getaddrinfo (?:EAI_AGAIN|ENOTFOUND) ({HOST})')
DNSSEC = re.compile(rf'DNSSEC validation failed for question ({HOST}) IN [A-Z0-9]{{1,16}}: [a-z0-9-]{{1,64}}')
STUB_DISABLED = re.compile(
    r'(?:Another process is already listening on (?:TCP|UDP) socket 127\.0\.0\.5[34]:53\.|'
    r'Failed to listen on (?:TCP|UDP) socket 127\.0\.0\.5[34]:53: [^\n]{1,128}\.)\n'
    r'Turning off local DNS stub support\.')
GO_ERRORS = {'no such host': 'Name not found', 'server misbehaving': 'DNS server failure response',
             'i/o timeout': 'DNS timeout', 'connection refused': 'DNS connection refused'}
TRANSPORTS = {'journal', 'stdout', 'syslog'}
SCOPE = ('Boot-local journal reports within the selected receipt-time window. Application reports are sampled from '
         'the retained tail. Retained Docker settings describe configured overrides. No DNS request is sent.')


def address(value):
    try:
        return str(ipaddress.ip_address(value[1:-1] if value.startswith('[') and value.endswith(']') else value))
    except ValueError:
        return None


def name_error(message):
    if match := GO_LOOKUP.fullmatch(message):
        server = address(match['server']) if match['server'] else None
        client = None
        error = match['error']
        if transport := GO_TRANSPORT.fullmatch(error):
            peer, _, port = transport['peer'].rpartition(':')
            if port != '53' or address(peer) != server:
                server = None
            elif transport['source']:
                client = socket_endpoint(f"{transport['protocol']}:{transport['source']}")
            error = transport['error']
        if error in GO_ERRORS:
            return GO_ERRORS[error], match['name'].rstrip('.').lower(), server, client
    if match := CURL.fullmatch(message) or GETADDRINFO.fullmatch(message):
        return 'Host lookup failed', match[1].rstrip('.').lower(), None, None
    if message in {'Temporary failure in name resolution', 'getaddrinfo: Temporary failure in name resolution',
                   'getaddrinfo: Name or service not known'}:
        return 'Name resolution failed', None, None, None
    return None


def replica_report(record):
    fields = record.get('container_fields', {})
    metadata = record['metadata']
    group_ids = container_identities(record.get('systemd_cgroup'))
    docker_sender = (metadata['transport'], metadata['uid'], metadata['comm']) == ('journal', '0', 'dockerd') and (
        fields.get('_EXE') in DOCKERD_EXECUTABLES and record.get('unit_metadata', {}).get('_SYSTEMD_UNIT') == 'docker.service')
    if not docker_sender and (metadata['comm'] == 'conmon' or group_ids and all(key[0] == 'Podman' for key in group_ids)):
        return None
    full, short = fields.get('CONTAINER_ID_FULL'), fields.get('CONTAINER_ID')
    if fields.get('CONTAINER_PARTIAL_MESSAGE') == 'true':
        return {'state': 'Uncertain', 'reason': 'The DNS message was flagged as a partial container log record.'}
    if len(group_ids) > 1:
        return {'state': 'Uncertain', 'reason': 'The journal process group identifies multiple containers.'}
    group = next(iter(group_ids), None)
    if group and group[0] == 'Docker':
        group_id = group[1]
        if (full and full != group_id) or (short and not group_id.startswith(short)):
            return {'state': 'Uncertain', 'reason': 'The reported container ID conflicts with the journal process group.'}
        return {'state': 'Supported', 'identifier': group_id,
                'reason': 'The journal recorded a Docker process group containing the full container ID.'}
    if docker_sender and full and (not short or full.startswith(short)) and group is None:
        return {'state': 'Supported', 'identifier': full, 'name': fields.get('CONTAINER_NAME'),
                'reason': 'The Docker journald driver reported the full container ID in a dockerd journal record.'}
    if docker_sender or full or short:
        return {'state': 'Uncertain', 'reason': 'The journal has no consistent full Docker ID from a supported sender or process group.'}
    return None


def invocation_record(record):
    fields = record.get('unit_metadata', {})
    unit, invocation = (fields.get(key) for key in ('_SYSTEMD_UNIT', '_SYSTEMD_INVOCATION_ID'))
    group = record.get('systemd_cgroup') or ''
    ref = record['reference']
    if (not unit or unit == 'docker.service' or not valid_invocation(invocation) or not ref.get('cursor_sha256')
            or record['metadata']['transport'] not in TRANSPORTS):
        return None
    parts = group.split('/')
    if parts.count(unit) != 1 or system_unit('/'.join(parts[:parts.index(unit)+1])) != unit:
        return None
    descendant = '/' + '/'.join(parts[parts.index(unit)+1:])
    if (not (replica := replica_report(record)) or replica['state'] != 'Supported'
            or container_identities(descendant) != {('Docker', replica['identifier'])}):
        return None
    return {'unit': unit, 'invocation_id': invocation, 'identifier': replica['identifier'], 'reference': ref}


def compose_invocations(row, anchors, conflicting_cursors):
    replica = row.get('replica', {})
    if replica.get('state') != 'Supported':
        return None
    ref = row['reference']
    eligible = [record for record in anchors.get(replica['identifier'], ())
                if record['reference']['boot_id'] == ref['boot_id']
                and 0 <= ref['monotonic_us'] - record['reference']['monotonic_us'] <= WINDOW_US
                and 0 <= ref['realtime_us'] - record['reference']['realtime_us'] <= WINDOW_US]
    if not eligible:
        return None
    pairs = {}
    for record in eligible:
        key = record['unit'], record['invocation_id']
        if key not in pairs or record['reference']['monotonic_us'] > pairs[key]['reference']['monotonic_us']:
            pairs[key] = record
    conflict = len(pairs) != 1 or any(record['reference']['cursor_sha256'] in conflicting_cursors for record in eligible)
    return {'state': 'Conflicting' if conflict else 'Supported', 'records': list(pairs.values())[:8]}


def event(record):
    meta, fields = record['metadata'], record.get('unit_metadata', {})
    if meta['transport'] not in TRANSPORTS:
        return None
    observed = {'reference': record['reference'], 'message': record['message'] if record['analysis_text_available'] else ''}
    if (meta['pid'], meta['uid'], meta['comm']) == ('1', '0', 'systemd'):
        action = SERVICE_LIFECYCLE.get(meta['message_id'])
        if fields.get('UNIT') == UNIT and action in {'failed', 'started'}:
            return {**observed, 'kind': action, 'unit': UNIT, 'invocation': fields.get('INVOCATION_ID')}
        return None
    unit = fields.get('_SYSTEMD_UNIT', '')
    if not record['analysis_text_available']:
        return None
    replica = replica_report(record)
    if not unit.endswith('.service') and not replica:
        return None
    unit = unit or 'Docker container journal'
    message = record['message'].removesuffix('\n')
    observed.update(unit=unit, invocation=fields.get('_SYSTEMD_INVOCATION_ID'))
    if unit == UNIT:
        if meta['comm'] not in {'systemd-resolve', 'systemd-resolved'}:
            return None
        if STUB_DISABLED.fullmatch(message):
            return {**observed, 'kind': 'stub'}
        if match := DNSSEC.fullmatch(message):
            return {**observed, 'kind': 'dnssec', 'name': match[1].rstrip('.').lower()}
    elif lookup := name_error(message):
        symptom, name, server, client = lookup
        return {**observed, 'kind': 'application', 'symptom': symptom, 'name': name, 'server': server,
                **({'client_socket': client} if client else {}),
                **({'replica': replica} if replica else {})}
    return None


def monotonic(row):
    return row['reference']['monotonic_us']


def resolver_link(application, resolver):
    if application.get('replica') or application['server'] not in STUBS or application['symptom'] in {'Name not found', 'Host lookup failed'}:
        return None
    at = monotonic(application)
    latest_start = max((row for row in resolver if row['kind'] == 'started' and monotonic(row) <= at),
                       key=monotonic, default=None)
    for row in reversed(resolver):
        stamp = monotonic(row)
        if not 0 < at - stamp <= WINDOW_US:
            continue
        # Starting can follow a stub bind failure in that same invocation.
        same_stub_invocation = (row['kind'] == 'stub' and row['invocation'] and latest_start
                                and row['invocation'] == latest_start['invocation'])
        if latest_start and stamp <= monotonic(latest_start) and not same_stub_invocation:
            continue
        if row['kind'] == 'dnssec':
            if application['name'] == row['name'] and application['symptom'] == 'DNS server failure response':
                return row
        elif row['kind'] in {'failed', 'stub'} and application['symptom'] in {'DNS timeout', 'DNS connection refused'}:
            return row
    return None


def application_case(row, resolver):
    other = resolver_link(row, resolver)
    if other:
        assessment = 'Local resolver implicated'
        reason = ('The service named the systemd-resolved stub and the resolver rejected the same DNS name shortly before this error.'
                  if other['kind'] == 'dnssec' else
                  'The service reported a timeout or refusal via the local stub shortly after a resolver service or listener failure.')
        step = 'Compare the resolver and application journal records for this name and time. Check why the resolver or validation failed.'
    elif row['symptom'] == 'Name not found':
        assessment = 'Name lookup failed in this service'
        reason = 'The service reported that the name could not be found. This does not establish that the resolver was unavailable.'
        step = 'Check the exact configured name, search domains and records visible to this service.'
    else:
        assessment = 'Service lookup failed; resolver link uncertain'
        reason = ('The report carries container context. Use the reporting replica to verify its resolver environment.' if row.get('replica') else
                  'The service named the local stub, but no matching preceding resolver fault was retained.' if row['server'] in STUBS else
                  'The error identifies a service lookup. This service’s use of the host resolver and the cause of the error are unverified.')
        step = 'Check the resolver, search domains and upstream configuration used by this service or its container.'
    if replica := row.get('replica'):
        step = ('Review the resolver reported at failure. Open Current resolver to compare with the live configuration.' if replica['state'] == 'Supported' else
                'Review the original journal record for a full, corroborated container ID before choosing a replica.')
    return {'unit': row['unit'], 'invocation': row['invocation'], 'assessment': assessment, 'reason': reason,
            'symptom': row['symptom'], 'name': row['name'], 'server': row['server'], 'first_check': step,
            'uncertainty': 'The matching reports leave transaction identity, the service network namespace and wider impact unverified.',
            'evidence': [row, other] if other else [row]}


def resolver_case(row):
    symptom = {'failed': 'Resolver service failure', 'stub': 'Local DNS stub disabled',
               'dnssec': 'DNSSEC validation failure'}[row['kind']]
    return {'unit': UNIT, 'invocation': row['invocation'], 'assessment': 'Local resolver reported a fault',
            'symptom': symptom, 'reason': 'A retained resolver or service manager record reports this condition.',
            'first_check': 'Inspect the resolver journal around this record and check which services used this resolver.',
            'name': row.get('name'), 'server': None, 'evidence': [row],
            'uncertainty': 'The report does not establish an outage for other names, interfaces, or services.'}


def attach_historical_resolvers(cases, runner):
    inspect = getattr(runner, 'read_container_metadata', None)
    configurations = {}
    for case in cases:
        row = case['evidence'][0]
        if not (replica := row.get('replica')):
            continue
        if replica['state'] != 'Supported':
            case['historical_resolver'] = {'configuration': {'state': 'Unknown', 'reason': replica['reason']}}
            continue
        identifier = replica['identifier']
        if identifier in configurations:
            config = configurations[identifier]
        elif inspect is None:
            config = {'state': 'Unknown', 'reason': 'Local Docker inspection is unavailable.'}
        elif len(configurations) >= MAX_DNS_INSPECTIONS:
            config = {'state': 'Unknown', 'reason': 'The retained container configuration lookup limit was reached.'}
        else:
            try:
                config = compose_dns_settings(inspect('Docker', identifier, 0), identifier)
            except (OSError, ValueError):
                config = {'state': 'Unknown', 'reason': 'Local Docker inspection could not be completed.'}
            configurations[identifier] = config
        if config['state'] != 'Unknown' and not 0 < config['created_realtime_us'] < row['reference']['realtime_us']:
            config = {'state': 'Unknown', 'reason': 'The container creation time does not precede the DNS report.'}
        case['historical_resolver'] = {'configuration': config}
        if row['server']:
            case['historical_resolver']['endpoint'] = {'address': row['server'], 'reference': row['reference']}


def historical_resolver_detail(history):
    if not history:
        return {}
    from .investigation import utc

    endpoint = history.get('endpoint')
    config = history['configuration']
    observed = 'Unknown · no resolver endpoint can be attributed to this replica.'
    if endpoint:
        address = endpoint['address']
        meaning = 'Resolver endpoint reported by the failing lookup. Its availability and role are unverified.'
        if address == EMBEDDED:
            meaning = 'Matches Docker’s embedded DNS address.'
            if history.get('upstream', {}).get('state', 'Unknown') == 'Unknown':
                meaning += ' The upstream server is unknown.'
        observed = f"{address} | Journal at {utc(endpoint['reference']['realtime_us'])} | {meaning}"
    fields = {'Resolver reported at failure': observed}
    if upstream := history.get('upstream'):
        fields.update(upstream_detail(upstream, utc))
    if config['state'] != 'Unknown':
        overrides = ', '.join(config['nameservers']) or 'No explicit overrides recorded'
        fields['Historical Docker DNS settings'] = (
            f"{overrides} | Docker settings for {config['project']}/{config['service']} "
            f"created at {utc(config['created_realtime_us'])}. Effective resolver and upstream use remain unverified.")
    else:
        fields['Historical Docker DNS settings'] = f"Unknown · {config['reason']}"
    return fields


def build(report, resolver_partitions, runner=None):
    cases, conflicts, unsupported = [], False, False
    for child in report['investigations']:
        boot = child['selected_boot']['boot_id']
        dedicated, _, unsupported_count = entries(resolver_partitions.get(boot, ''), boot)
        unsupported |= bool(unsupported_count)
        sources = [rows for _, rows, _ in journal_rows(child, child['journal_records'])]
        sources.append([evidence_record(row) for row in dedicated])
        events, anchors = {}, defaultdict(list)
        seen_invocations, conflicting_cursors = {}, set()
        for rows in sources:
            for record in rows:
                cursor = record['reference'].get('cursor_sha256')
                if cursor:
                    anchor = invocation_record(record)
                    if cursor in seen_invocations and seen_invocations[cursor] != anchor:
                        conflicting_cursors.add(cursor)
                    if anchor and seen_invocations.get(cursor) != anchor:
                        anchors[anchor['identifier']].append(anchor)
                    seen_invocations[cursor] = anchor
                if not (row := event(record)):
                    continue
                ref = row['reference']
                identity = ref.get('cursor_sha256') or (ref['realtime_us'], ref['monotonic_us'], row['message'], row['unit'])
                if identity in events and events[identity] != row:
                    events[identity] = None
                    conflicts = True
                else:
                    events[identity] = row
        groups = defaultdict(list)
        for row in sorted((row for row in events.values() if row), key=monotonic):
            groups[row['kind'] == 'application'].append(row)
        resolver = groups[False]
        for row in groups[True]:
            case = application_case(row, resolver)
            if invocation := compose_invocations(row, anchors, conflicting_cursors):
                case['compose_invocations'] = invocation
            cases.append(case)
        cases.extend(resolver_case(row) for row in resolver if row['kind'] != 'started')
    cases.sort(key=lambda case: (len(case['evidence']) == 1, case['unit'] != UNIT,
                                 -case['evidence'][0]['reference']['realtime_us']))
    retained = cases[:MAX_CASES]
    attach_historical_resolvers(retained, runner)
    coverage = {key: report['query_coverage'].get(key, {'state': 'not_requested'})
                for key in ('tail', 'resolver_events', 'systemd_events')}
    return {'cases': retained, 'matching_cases': len(cases), 'scope': SCOPE, 'coverage': coverage,
            'partial': conflicts or unsupported or report['scope_limit_reached'] or len(cases) > MAX_CASES or any(
                source['state'] != 'available' or source.get('record_limit_reached') for source in coverage.values()),
            'conflicting_records': conflicts}


def detail(case):
    from .investigation import utc

    first = case['evidence'][0]['reference']
    result = {'Observed': case['symptom'], 'What it means': case['reason'], 'Uncertainty': case['uncertainty'],
            'Service': case['unit'], 'Invocation': case['invocation'] or 'Unknown', 'Boot': first['boot_id'],
            'Name': case['name'] or 'Unknown',
            **(historical_resolver_detail(case['historical_resolver']) if case.get('historical_resolver') else
               {'Reported DNS server': case['server'] or 'Unknown'}),
            'First check': case['first_check'],
            'Journal evidence': [f"{utc(row['reference']['realtime_us'])} | {row['unit']} | {row['message']}"
                                 for row in case['evidence']]}
    if replica := case['evidence'][0].get('replica'):
        result['Reporting container'] = replica.get('identifier', 'Unknown')
        if replica.get('name'):
            result['Container name in journal'] = replica['name']
        result['Container attribution'] = replica['reason']
        if case['unit'] == 'docker.service':
            result['Service'] = 'docker.service (journal sender). Use the Compose systemd unit to verify the replica.'
    if invocations := case.get('compose_invocations'):
        result['Compose invocation evidence'] = [f"{record['unit']} | {record['invocation_id']} | "
                                                  f"{utc(record['reference']['realtime_us'])}"
                                                  for record in invocations['records']]
        if invocations['state'] == 'Conflicting':
            result['Compose invocation evidence'].insert(0, 'Conflicting journal associations.')
        else:
            record = invocations['records'][0]
            result['Historical Compose service'] = record['unit']
            result['Historical invocation'] = record['invocation_id']
    return result


def invocation_selector(case):
    if not case or not (evidence := case.get('compose_invocations')):
        return None
    if evidence['state'] == 'Conflicting':
        return 'conflicting'
    record = evidence['records'][0]
    return f"{record['unit']}:{record['invocation_id']}"


def replica_selector(case):
    if not case:
        return None
    row = case['evidence'][0]
    if not (replica := row.get('replica')) or replica['state'] != 'Supported':
        return None
    ref = row['reference']
    return replica['identifier'], ref['boot_id'], ref['realtime_us']
