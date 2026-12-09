"""Join retained firewall change reports, terminal verdicts and exact SSH flows."""
from collections import defaultdict
import ipaddress
import re

from .configuration_history import AUDIT_PATHS, fields
from .evidence_links import Evidence, journal_rows
from .firewall import packet_context
from .journal import NFT_EXECUTABLES, entries, evidence_record
from .ssh import COMM

MAX_RECORDS = 256
RULE_WINDOW_US = 300_000_000
TRACE_WINDOW_US = 1_000_000
SSH_WINDOW_US = 120_000_000
NAME = r'[A-Za-z0-9_.-]{1,64}'
SCOPE = rf'(?P<family>ip6?|inet) (?P<table>{NAME}) (?P<chain>{NAME})'
CHANGE = re.compile(rf'(?P<action>add|insert|replace|delete) rule {SCOPE} (?P<body>[^\r\n]{{1,2048}})')
MUTATION = re.compile(rf'(?:add|delete|destroy|flush|rename|replace|insert) '
                      rf'(?P<object>table|chain|rule|set|element|map) (?P<family>ip6?|inet) (?P<table>{NAME})(?: |$)')
TRACE = re.compile(rf'trace id (?P<id>[0-9a-f]{{8}}) {SCOPE} (?P<body>[^\r\n]{{1,4096}})')
DELETE_HANDLE = re.compile(r'handle ([1-9][0-9]{0,19})')
RULE = re.compile(r'(?P<expression>.+?) # handle (?P<handle>[1-9][0-9]{0,19})')
DROP = re.compile(r'rule (?P<rule>.+) \(verdict drop\)')
AUDIT = re.compile(r'type=NETFILTER_CFG msg=audit\(([0-9]{1,12})\.([0-9]{3}):([0-9]{1,12})\): (.{1,2048})')
AUDIT_OPS = {'nft_register_rule', 'nft_unregister_rule', 'nft_register_chain', 'nft_unregister_chain',
             'nft_register_table', 'nft_unregister_table', 'nft_register_setelem', 'nft_unregister_setelem',
             'xt_replace', 'replace'}
AUDIT_TABLE = re.compile(rf'{NAME}(?::[0-9]{{1,20}}(?:;[?A-Za-z0-9_.-]{{1,64}}:[0-9]{{1,20}})?)?')
ADDRESS = r'[0-9a-fA-F:.]{1,45}'
PORT = r'[0-9]{1,5}'
SSH_CONNECTION = re.compile(rf'Connection from ({ADDRESS}) port ({PORT}) on ({ADDRESS}) port ({PORT})(?: rdomain "[^"\r\n]{{0,64}}")?')
SSH_TIMEOUT = re.compile(rf'(?:Timeout, client not responding from |Timeout before authentication for )'
                         rf'(?:user [^\s]{{1,100}} )?({ADDRESS}) port ({PORT})(?: \[preauth\])?')
HISTORY_GREP = (r'^(?:(?:add|delete|destroy|flush|insert|rename|replace) (?:table|chain|rule|set|element|map|ruleset)'
                r'|trace id |\[UFW (?:LIMIT )?BLOCK\]|Connection from |Timeout, client not responding from '
                r'|Timeout before authentication for |W: Received event for an unknown table)')


def relative(earlier, later):
    return later.scope[1] - earlier.scope[1]


def flow(src, sport, dst, dport):
    try:
        source, destination = ipaddress.ip_address(src), ipaddress.ip_address(dst)
        sport, dport = int(sport), int(dport)
        if source.version == destination.version and 0 < sport <= 65535 and 0 < dport <= 65535:
            return str(source), sport, str(destination), dport
    except ValueError:
        pass
    return None


def trace_flow(body):
    """Extract an exact numeric TCP tuple from a retained nft packet report."""
    values = []
    for pattern in (rf'ip6? saddr ({ADDRESS})', rf'tcp sport ({PORT})',
                    rf'ip6? daddr ({ADDRESS})', rf'tcp dport ({PORT})'):
        matches = re.findall(r'(?:^| )'+pattern+r'(?= |$)', body)
        if len(matches) != 1:
            return None
        values.append(matches[0])
    return flow(*values)


def scope(match):
    return match['family'], match['table'], match['chain']


def monitor_identity(record):
    meta = record['metadata']
    unit = record.get('unit_metadata', {})
    exe = record.get('container_fields', {}).get('_EXE')
    if (meta['transport'] == 'stdout' and meta['uid'] == '0' and meta['comm'] == 'nft'
            and exe in NFT_EXECUTABLES and re.fullmatch(r'[1-9][0-9]{0,9}', meta['pid'])
            and unit.get('_SYSTEMD_UNIT') and unit.get('_SYSTEMD_INVOCATION_ID')):
        return meta['pid'], unit['_SYSTEMD_UNIT'], unit['_SYSTEMD_INVOCATION_ID']
    return None


def read_audit(reader, since, until):
    rows, coverage, seen = [], {}, set()
    for path in AUDIT_PATHS:
        if since is None or until is None:
            coverage[path+' · firewall'] = 'No bounded wall-clock window'
            continue
        try:
            text, clipped = reader.read_tail(path, 262144)
        except (OSError, ValueError, AttributeError, KeyError):
            coverage[path+' · firewall'] = 'Missing, unreadable or unsupported'
            continue
        coverage[path+' · firewall'] = 'Partial · byte limit or partial line' if clipped else 'Read'
        for line in text.split('\n'):
            match = AUDIT.fullmatch(line.partition('\x1d')[0])
            if not match:
                continue
            seconds, millis, serial, payload = match.groups()
            stamp = int(seconds)*1_000_000 + int(millis)*1000
            if not since <= stamp <= until:
                continue
            data = fields(payload)
            op, table, family = (data.get(key, '') for key in ('op', 'table', 'family'))
            event = stamp, serial, table, family, op
            if (op not in AUDIT_OPS or not AUDIT_TABLE.fullmatch(table) or not family.isascii()
                    or not re.fullmatch(r'(?:[0-9]{1,3}|ip6?|inet|ipv[46]|arp|bridge|netdev)', family)
                    or event in seen):
                continue
            seen.add(event)
            rows.append({'category': 'Firewall change', 'component': table, 'change': 'Netfilter change audited',
                         'realtime_us': stamp, 'boot_id': None, 'failure': None, 'assessment': 'Uncertain',
                         'completion': 'Operation reported',
                         'reason': 'The audit record identifies a Netfilter operation but does not provide a rule expression, boot or packet verdict.',
                         'missing': 'The exact historical rule and a packet verdict tied to it.',
                         'source': {'path': path, 'event_serial': serial, 'operation': op, 'family': family}})
    return rows, coverage


def correlate_service(row, packet, verdict, connections, timeouts, failures):
    # A tuple identifies the flow. The same journal invocation and process are
    # required for SSH outcome records, even when a peer port is reused.
    endpoints = packet[:4]
    candidates = [(item, value) for item, value in connections if value in {
                  endpoints, (endpoints[2], endpoints[3], endpoints[0], endpoints[1])}
                  and 0 < relative(item, verdict) <= SSH_WINDOW_US]
    if len(candidates) != 1:
        row['missing'] = 'A unique retained service connection for this exact TCP flow.'
        return
    connection, endpoint = candidates[0]
    meta = connection.record['metadata']
    fields = connection.record.get('unit_metadata', {})
    unit, invocation = fields.get('_SYSTEMD_UNIT'), fields.get('_SYSTEMD_INVOCATION_ID')
    row['journal_references'].append(connection.link())
    row['reason'] += ' The TCP endpoints match a retained SSH connection.'
    if not unit or not invocation or not re.fullmatch(r'[1-9][0-9]{0,9}', meta['pid']):
        row['missing'] = 'Service identity and invocation for the matching SSH connection.'
        return
    row['service'] = unit
    matching = [item for item, peer in timeouts if peer == endpoint[:2]
                and item.record['metadata']['pid'] == meta['pid']
                and item.record.get('unit_metadata', {}).get('_SYSTEMD_INVOCATION_ID') == invocation
                and item.record.get('unit_metadata', {}).get('_SYSTEMD_UNIT') == unit
                and 0 < relative(verdict, item) <= SSH_WINDOW_US]
    service_failures = [item for item in failures.get(unit, ())
                        if item.record.get('unit_metadata', {}).get('INVOCATION_ID') == invocation
                        and 0 < relative(verdict, item) <= SSH_WINDOW_US]
    if len(service_failures) == 1 or len(matching) == 1:
        row['service_assessment'] = 'Supported sequence'
    if len(service_failures) == 1:
        row['failure'] = service_failures[0].link()
        row['reason'] += ' Systemd later reported a failure in that service invocation.'
    if len(matching) == 1:
        row['journal_references'].append(matching[0].link())
        row['reason'] += ' The same SSH process and invocation later reported a timeout for the peer.'
    row['missing'] = ('Evidence that the packet drop caused the later failure or timeout.'
                      if row['failure'] or len(matching) == 1 else
                      'A uniquely attributable SSH timeout or service failure for this invocation.')


def boot_rows(records, failures, limited):
    changes, verdicts, mutations, connections, timeouts, labels = [], [], [], [], [], []
    packets = defaultdict(list)
    for record in records:
        value = record.record
        message = value.get('message')
        if not isinstance(message, str):
            continue
        producer = monitor_identity(value)
        meta = value['metadata']
        if producer:
            if message == 'flush ruleset' or message.startswith('W: Received event for an unknown table'):
                mutations.append((producer, None, record))
            elif (match := MUTATION.match(message)):
                mutations.append((producer, (match['family'], match['table']), record))
                if rule := CHANGE.fullmatch(message):
                    changes.append((producer, scope(rule), rule['action'], rule['body'], record))
            elif match := TRACE.fullmatch(message):
                target = scope(match)
                key = producer, target, match['id']
                body = match['body']
                if body.startswith('packet: '):
                    if parsed := trace_flow(body[8:]):
                        packets[key].append((parsed, record))
                elif (drop := DROP.fullmatch(body)) and (rule := RULE.fullmatch(drop['rule'])):
                    verdicts.append((key, rule['handle'], rule['expression'], record))
        elif meta['uid'] == '0' and meta['transport'] == 'syslog' and meta['comm'] in COMM:
            if (match := SSH_CONNECTION.fullmatch(message)) and (parsed := flow(*match.groups())):
                connections.append((record, parsed))
            elif match := SSH_TIMEOUT.fullmatch(message):
                try:
                    timeouts.append((record, (str(ipaddress.ip_address(match[1])), int(match[2]))))
                except ValueError:
                    pass
        elif meta['transport'] == 'kernel' and (packet := packet_context(message)):
            if packet['reported_label'] in {'BLOCK', 'LIMIT BLOCK'}:
                labels.append((record, packet))

    rows = []
    for producer, target, action, body, record in changes:
        rule = RULE.fullmatch(body)
        deleted = DELETE_HANDLE.fullmatch(body) if action == 'delete' else None
        handle = rule['handle'] if rule else deleted[1] if deleted else None
        row = {'category': 'Firewall change', 'component': ' '.join(target), 'change': f'nftables rule {action}',
               'realtime_us': record.reference['realtime_us'], 'boot_id': record.scope[0], 'failure': None,
               'assessment': 'Uncertain', 'service_assessment': 'Uncertain', 'source': record.link(),
               'completion': f'Handle {handle}' if handle else 'Rule handle unverified',
               'reason': 'A retained nftables monitor report identifies a rule change. Its packet impact is unverified.',
               'missing': 'A terminal packet verdict tied to the exact retained rule.'}
        matches = [(key, verdict) for key, handle, expression, verdict in verdicts
                   if rule and key[:2] == (producer, target) and rule['handle'] == handle
                   and rule['expression'] == expression and 0 < relative(record, verdict) <= RULE_WINDOW_US]
        for key, verdict in matches if action != 'delete' else ():
            competing = any(stream == producer and location in {None, target[:2]} and
                            0 <= relative(record, item) <= relative(record, verdict) and item is not record
                            for stream, location, item in mutations)
            if limited or competing:
                row['reason'] = 'A matching drop trace was retained, but an intervening or omitted change makes the rule identity uncertain.'
                row['journal_references'] = [verdict.link()]
                continue
            row['assessment'] = 'Supported sequence'
            row['completion'] = f'Trace drop · handle {handle}'
            row['reason'] = 'The same monitor stream recorded the changed rule and then a terminal drop with the matching table, chain, handle and rule expression.'
            row['journal_references'] = [verdict.link()]
            candidates = [(packet, item) for packet, item in packets[key]
                          if 0 <= relative(item, verdict) <= TRACE_WINDOW_US]
            row['missing'] = 'A unique numeric TCP tuple from the same packet trace.'
            if len(candidates) == 1:
                packet, item = candidates[0]
                row['packet'] = packet
                row['journal_references'].insert(0, item.link())
                correlate_service(row, packet, verdict, connections, timeouts, failures)
            break
        rows.append(row)
    for record, packet in labels[-8:]:
        rows.append({'category': 'Firewall traffic', 'component': packet['destination_address'],
                     'change': 'UFW block-labelled packet', 'completion': 'Verdict unverified', 'assessment': 'Uncertain',
                     'reason': 'The kernel logged a configurable UFW block label. The final packet verdict and historical rule are unverified.',
                     'missing': 'A terminal verdict and historical rule identity for this packet.',
                     'realtime_us': record.reference['realtime_us'], 'boot_id': record.scope[0],
                     'source': record.link(), 'failure': None})
    return rows


def collect(report, runner, reader, since, until, failure_scopes):
    from .workflows import partition

    rows, coverage = read_audit(reader, since, until)
    originals = {}
    query = getattr(runner, 'read_firewall_history', None)
    grouped = {}
    meta = {}
    if query and since is not None and until is not None:
        boot = report['boot_filter']['resolved']
        result = query(since, until, boot_id=boot, system=report['journal_scope']['requested'] == 'system')
        grouped, meta = partition(result, since, until, boot)
    limited = meta.get('records_retained', 0) > MAX_RECORDS or meta.get('record_limit_reached', False)
    coverage['Firewall history journal'] = (
        'Partial · window record limit reached' if limited else
        'Read' if meta.get('state') == 'available' else 'Targeted history unavailable · using retained journal')
    children = {child['selected_boot']['boot_id']: child for child in report['investigations']}
    for boot in sorted(set(children) | set(grouped))[:7]:
        child = children.get(boot, {})
        parsed = entries(grouped[boot], boot)[0] if boot in grouped else []
        originals[boot] = [evidence_record(item) for item in parsed]
        sources = [('firewall_history', originals[boot]), *[(name, items) for name, items, _ in
                   journal_rows(child, child.get('journal_records', []))],
                   *[(key, child.get(key, {}).get('records', [])) for key in ('firewall_analysis', 'ssh_analysis')]]
        evidence, seen = [], set()
        for source, records in sources:
            for index, record in enumerate(records):
                ref = record['reference']
                stamp, cursor = ref['realtime_us'], ref.get('cursor_sha256')
                if (since is not None and stamp < since) or (until is not None and stamp > until):
                    continue
                if cursor and cursor in seen:
                    continue
                if cursor:
                    seen.add(cursor)
                evidence.append(Evidence(source, index, record))
        rows.extend(boot_rows(evidence, failure_scopes.get(boot, {}), limited))
    if len(set(children) | set(grouped)) > 7:
        coverage['Firewall history journal'] += ' · boot limit reached'
    return rows, originals, coverage
