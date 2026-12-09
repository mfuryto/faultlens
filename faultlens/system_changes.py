"""Bounded historical package and service observations for Investigate."""
from collections import Counter, defaultdict
import re

from .configuration_history import collect as configuration_history, relate
from .container_history import collect as container_history
from .evidence_links import Evidence, journal_rows
from .firewall_changes import collect as firewall_changes
from .journal import CRON_EXECUTABLES, NETWORKD_EXECUTABLES, SERVICE_LIFECYCLE
from .kernel_history import build as kernel_history
from .linux import LinuxSources
from .package_history import collect as apt_history, local_times
from .systemd_changes import changes as systemd_changes, manager_records

PACKAGE_LOGS = ('/var/log/dpkg.log', '/var/log/dpkg.log.1')
TOKEN = re.compile(r'[a-zA-Z0-9.+:~_-]{1,256}')
PACKAGE_ACTIONS = {'install', 'upgrade', 'downgrade', 'remove', 'purge'}
MAX_ROWS = 48
WINDOW_US = 300_000_000
SERVICE_ACTIONS = {
    'starting': 'Service start attempted', 'started': 'Service start reported',
    'stopped': 'Service stop reported', 'restart': 'Service restart scheduled',
}



def package_changes(reader, since, until):
    coverage = {}
    rows = []
    if since is None or until is None:
        return rows, dict.fromkeys(PACKAGE_LOGS, 'No bounded wall-clock window')
    pending = {}
    for path in reversed(PACKAGE_LOGS):
        try:
            content = reader.read(path, 262144)
        except (OSError, ValueError, KeyError):
            coverage[path] = 'Missing, unreadable or over byte limit'
            pending.clear()
            continue
        skipped = 0
        for number, line in enumerate(content.splitlines(), 1):
            fields = line.split()
            if len(fields) < 3 or fields[2] not in PACKAGE_ACTIONS | {'status'}:
                continue
            if len(line) > 1024 or len(fields) != 6 or not all(TOKEN.fullmatch(value) or value == '<none>'
                                           for value in fields[3:]):
                skipped += 1
                pending.clear()
                continue
            date, clock, action, first, second, last = fields
            local = date + ' ' + clock
            timestamps = local_times(local)
            if len(timestamps) != 1:
                skipped += 1
                pending.clear()
                continue
            stamp = next(iter(timestamps))
            if action == 'status':
                if first not in {'installed', 'config-files', 'not-installed'}:
                    continue
                row = pending.pop(second, None)
                if (row is not None and row['change'] in {'install', 'upgrade', 'downgrade'}
                        and first == 'installed' and row['new'] == last
                        and row['realtime_us'] <= stamp <= until):
                    row['completion'] = 'Installed according to dpkg'
                    row['completion_realtime_us'] = stamp
                    row['references'] = [{'path': path, 'line': number, 'message': line}]
                    row['reason'] = 'Dpkg reports the requested version as installed. The affected service remains unverified.'
                    row['missing'] = 'Boot identity and evidence tying the package to a failed operation.'
                continue
            package, previous, new = first, second, last
            pending.pop(package, None)
            if since <= stamp <= until:
                row = {'category': 'Package action', 'change': action, 'component': package,
                    'realtime_us': stamp, 'boot_id': None, 'previous': previous, 'new': new,
                    'assessment': 'Uncertain', 'completion': 'Completion unverified',
                    'reason': 'The dpkg log reports an action in the window. Its boot, affected service and completion are unverified.',
                    'missing': 'Package completion, boot identity and evidence tying the package to the failed operation.',
                    'source': {'path': path, 'line': number, 'reported_local_time': local, 'message': line}}
                rows.append(row)
                pending[package] = row
        coverage[path] = f'Partial · {skipped} invalid or ambiguous action rows omitted' if skipped else 'Read'
    return rows, coverage


def lifecycle_relation(action, evidence, failures):
    stamp = evidence.scope[1]
    fields = evidence.record['unit_metadata']
    invocation = fields.get('INVOCATION_ID')
    nearby = [failure for failure in failures if abs(failure.scope[1] - stamp) <= WINDOW_US]
    if not nearby:
        return 'No incident link', 'No nearby failure for this unit in the retained boot.', None
    if action == 'starting' and invocation:
        same_attempt = [failure for failure in nearby if failure.scope[1] >= stamp
                        and failure.record['unit_metadata'].get('INVOCATION_ID') == invocation]
        nearby = same_attempt or nearby
    distance = min(abs(failure.scope[1] - stamp) for failure in nearby)
    nearest = [failure for failure in nearby if abs(failure.scope[1] - stamp) == distance]
    if len(nearest) != 1 or distance == 0:
        return 'Uncertain', 'The retained failure reports do not establish a unique order or counterpart.', None
    failure = nearest[0]
    failed_invocation = failure.record['unit_metadata'].get('INVOCATION_ID')
    if failure.scope[1] < stamp:
        return 'After failure', 'The lifecycle report followed the unit failure in this boot.', failure.link()
    if invocation and invocation == failed_invocation and action == 'starting':
        return 'Supported sequence', 'Systemd reported a start attempt followed by failure for the same boot, unit and invocation.', failure.link()
    if invocation and failed_invocation and invocation != failed_invocation:
        return 'Uncertain', 'The change and failure concern different invocations of the unit.', failure.link()
    return 'Uncertain', 'The same unit failed later, but the retained records do not tie this change to the failure.', failure.link()


def apt_changes(transactions, runs, terminals, failures):
    intervals = Counter((tx['start'], tx['end']) for tx in transactions)
    rows = []
    for tx in transactions:
        start, end = tx['start'], tx['end']
        completion = ('APT reported an error' if tx['failed'] else
                      'Completed according to APT' if end is not None else 'Completion unverified')
        interval = start, end
        blocks = terminals.get(interval, [])
        events = blocks[0] if len(blocks) == intervals[interval] == 1 else []
        names = Counter(name for _, package, _, _, _ in tx['changes']
                        for name in {package, package.partition(':')[0]})
        by_version = defaultdict(list)
        for event in events:
            if names[event[0]] == 1:
                by_version[event[:2]].append(event)
        for action, package, old, new, source in tx['changes']:
            related = {(event[2], event[3]['line']): event
                       for name in {package, package.partition(':')[0]}
                       for event in by_version.get((name, new), ())}
            assessment = 'Uncertain'
            failure = None
            reason = 'No uniquely matched package configuration and service failure evidence was retained.'
            refs = list(tx['references'])
            if len(related) == 1:
                _, _, unit, setup, error = next(iter(related.values()))
                refs.extend([setup, error])
                candidates = [item for item in failures[unit]
                              if start <= item.reference['realtime_us'] < end + 1_000_000]
                if len(candidates) == 1 and end - start <= WINDOW_US:
                    failure = candidates[0].link()
                    assessment = 'Supported sequence'
                    reason = (f'The matching APT terminal log reports a failed {unit} job during package '
                              'configuration. One manager failure for that unit was retained in the transaction window.')
                else:
                    reason = (f'The APT terminal log reports a failed {unit} job during package configuration, '
                              'but the journal or transaction time bounds do not support a unique match.')
            rows.append({'category': 'Package action', 'change': action, 'component': package,
                         'realtime_us': end if end is not None else start, 'boot_id': None, 'previous': old, 'new': new,
                         'completion': completion, 'initiator': 'unattended-upgrade' if tx['unattended'] else None,
                         'assessment': assessment, 'reason': reason, 'source': source, 'references': refs,
                         'failure': failure, 'missing': 'The package logs carry no boot or invocation ID. '
                         'The cause of a failed service job and the effective configuration remain unverified.',
                         'transaction_start_us': start, 'transaction_end_us': end})
    for stamp, success, refs in runs:
        rows.append({'category': 'Unattended upgrade', 'change': 'Unattended upgrade run',
                     'component': 'unattended-upgrade', 'realtime_us': stamp, 'boot_id': None,
                     'completion': 'Run reported success' if success else 'Run reported an error',
                     'assessment': 'Uncertain', 'source': refs[-1], 'references': refs[:-1],
                     'reason': 'The unattended-upgrade log reports a run outcome. Package versions and service effects require separate evidence.',
                     'missing': 'Per-package results and an explicit service failure reference.'})
    return rows


def merge_package_actions(dpkg, apt):
    """Keep one action when package, versions and one containing transaction agree."""
    by_action = defaultdict(list)
    for row in apt:
        if row['category'] == 'Package action':
            key = tuple(row[field] for field in ('change', 'component', 'previous', 'new'))
            by_action[key].append(row)
    retained = []
    for row in dpkg:
        key = tuple(row[field] for field in ('change', 'component', 'previous', 'new'))
        stamp = row['realtime_us']
        matches = [item for item in by_action[key] if item['transaction_end_us'] is not None and
                   item['transaction_start_us'] <= stamp < item['transaction_end_us'] + 1_000_000]
        if len(matches) == 1:
            match = matches[0]
            if not any(ref['path'] in PACKAGE_LOGS for ref in match['references']):
                match['references'].append(row['source'])
            completed_at = row.get('completion_realtime_us')
            if completed_at is not None and completed_at < match['transaction_end_us'] + 1_000_000:
                match['references'].extend(row['references'])
                match['transaction_result'] = match['completion']
                match['completion'] = row['completion']
        else:
            retained.append(row)
    return retained + apt


RUNTIME_UNIT_ACTIONS = {
    'starting': 'Unit activation attempted', 'started': 'Unit activation reported',
    'stopped': 'Unit deactivation reported', 'failed': 'Unit failure reported',
}
CRON_DISPATCH = re.compile(r'\(([a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,126}\$?)\) CMD \((.+)\)')
NETWORK_CARRIER = re.compile(r'([A-Za-z0-9_.-]{1,15}): (Gained|Lost) carrier')


def runtime_row(event, category, component, change, missing):
    return {'category': category, 'change': change, 'component': component,
            'realtime_us': event.reference['realtime_us'], 'boot_id': event.scope[0],
            'assessment': 'Uncertain', 'reason': 'This runtime observation has no verified link to a file change or incident.',
            'missing': missing, 'source': event.link()}


def unit_runtime(event, unit, action):
    fields = event.record['unit_metadata']
    expected_job = {'starting': 'start', 'started': 'start', 'stopped': 'stop'}.get(action)
    if action not in RUNTIME_UNIT_ACTIONS or expected_job and fields.get('JOB_TYPE', expected_job) != expected_job:
        return None
    outcome = fields.get('JOB_RESULT')
    if action in ('started', 'stopped') and outcome not in (None, 'done'):
        return None
    if unit.endswith('.timer'):
        missing = 'The triggered job and its outcome. Timer activation does not establish job execution.'
        category = 'Timer runtime'
    else:
        missing = 'The effective mount settings, backing device and independent mount state.'
        category = 'Mount runtime'
    return runtime_row(event, category, unit, RUNTIME_UNIT_ACTIONS[action], missing)


def journal_runtime(journal):
    seen = set()
    for index, record in enumerate(journal):
        meta = record['metadata']
        executable = meta.get('runtime_executable')
        message = record['message']
        if not record['analysis_text_available'] or not isinstance(message, str) or not message.isprintable():
            continue
        event = Evidence('main', index, record)
        cursor = event.reference.get('cursor_sha256')
        if cursor and cursor in seen:
            continue
        if cursor:
            seen.add(cursor)
        if (executable in CRON_EXECUTABLES and meta['transport'] == 'syslog'
                and meta['comm'] in ('cron', 'crond', 'CRON', 'CROND')):
            if match := CRON_DISPATCH.fullmatch(message):
                yield runtime_row(event, 'Cron runtime', match[1], 'Cron command dispatch reported',
                                  'Command completion and the originating crontab version.')
        elif (executable in NETWORKD_EXECUTABLES and meta['comm'] in ('systemd-network', 'systemd-networkd')
              and record.get('unit_metadata', {}).get('_SYSTEMD_UNIT') == 'systemd-networkd.service'):
            if match := NETWORK_CARRIER.fullmatch(message):
                yield runtime_row(event, 'Network runtime', match[1], 'Carrier ' + match[2].lower() + ' reported',
                                  'The initiating operation, IP connectivity and the affected service.')


def build(report, reader=None, runner=None):
    rows = []
    stamps = []
    all_failures = defaultdict(list)
    configuration_contexts = []
    failure_scopes = {}
    for child in report['investigations']:
        records = list(manager_records(child))
        journal = [(fields['UNIT'], action, event) for event in records
                   if (fields := event.record.get('unit_metadata', {})).get('UNIT', '').endswith(
                       ('.service', '.timer', '.mount', '.automount'))
                   and (action := SERVICE_LIFECYCLE.get(event.record['metadata']['message_id']))]
        failures = defaultdict(list)
        other_unit_failures = defaultdict(list)
        for unit, action, evidence in journal:
            if action == 'failed':
                if unit.endswith('.service'):
                    failures[unit].append(evidence)
                    all_failures[unit].append(evidence)
                else:
                    other_unit_failures[unit].append(evidence)
        for unit, action, evidence in journal:
            if not unit.endswith('.service'):
                if observation := unit_runtime(evidence, unit, action):
                    rows.append(observation)
                continue
            if action == 'failed':
                continue
            status, reason, failure = lifecycle_relation(action, evidence, failures[unit])
            rows.append({'category': 'Systemd lifecycle', 'change': SERVICE_ACTIONS[action], 'component': unit,
                         'realtime_us': evidence.reference['realtime_us'], 'boot_id': evidence.scope[0],
                         'assessment': status, 'reason': reason, 'source': evidence.link(), 'failure': failure,
                         'missing': 'The initiating operation or configuration change and evidence of its effect.'})
        rows.extend(systemd_changes(records, failures))
        boot_journal = child.get('journal_records', [])
        rows.extend(journal_runtime(boot_journal))
        stamps.extend(record['reference']['realtime_us'] for record in boot_journal)
        configuration_contexts.append((records, failures | other_unit_failures, boot_journal))
        failure_scopes[child['selected_boot']['boot_id']] = failures

    since = report['requested_window']['since_realtime_us']
    until = report['requested_window']['until_realtime_us']
    if report['mode'] == 'before-restart' and stamps:
        since, until = min(stamps), max(stamps)
    if report['selection_state'] == 'unavailable':
        since = until = None
    reader = reader if reader is not None else LinuxSources()
    packages, coverage = package_changes(reader, since, until)
    transactions, runs, terminal, apt_coverage = apt_history(reader, since, until)
    coverage.update(apt_coverage)
    package_rows = merge_package_actions(packages, apt_changes(transactions, runs, terminal, all_failures))
    versions, kernel_records, kernel_coverage = kernel_history(report, package_rows, runner, since, until)
    rows.extend(package_rows)
    rows.extend(versions)
    configurations, configuration_coverage = configuration_history(reader, runner, since, until)
    relate(configurations, configuration_contexts)
    rows.extend(configurations)
    containers, container_records, container_coverage = container_history(report, runner, since, until, failure_scopes)
    rows.extend(containers)
    firewall_rows, firewall_records, firewall_coverage = firewall_changes(report, runner, reader, since, until, failure_scopes)
    rows.extend(firewall_rows)
    # Keep supported links visible even when unrelated package activity fills the window.
    rank = {'Supported sequence': 0, 'Reload job failed': 0, 'Start blocked by configuration': 0,
            'After failure': 1, 'Uncertain': 2, 'No incident link': 3}
    supplementary = {'Timer runtime', 'Mount runtime', 'Cron runtime', 'Network runtime'}
    rows.sort(key=lambda row: (row['category'] in supplementary, rank[row['assessment']],
                               row['change'] != 'Booted kernel release', -row['realtime_us']))
    journal_coverage = {query: ('Record limit reached' if meta['record_limit_reached'] else meta['state'])
                        for query, meta in report['query_coverage'].items() if query in {'tail', 'systemd_events'}}
    if 'systemd_events' not in journal_coverage:
        journal_coverage['systemd_events'] = 'Not queried'
    return {'journal_coverage': journal_coverage, 'rows': rows[:MAX_ROWS], 'row_limit_reached': len(rows) > MAX_ROWS, 'package_coverage': coverage, 'configuration_coverage': configuration_coverage, 'container_coverage': container_coverage,
            'firewall_coverage': firewall_coverage, 'firewall_journal_records': firewall_records,
            'container_journal_records': container_records, 'kernel_journal_records': kernel_records,
            'kernel_coverage': ({'Kernel history '+boot: state for boot, state in kernel_coverage.items()}
                                or {'Kernel history': 'No retained boot scope'}),
            'limits': ['Package log timestamps use current local timezone rules. The logs carry no boot identity.',
                       'Active package logs and their first supported rotations are read within byte limits.',
                       'APT completion describes the reported transaction outcome. A failed transaction can apply some package changes.',
                       'Manager reload completion and unstructured unit-change reports depend on the journal tail. Reload attempts, service reload jobs and configuration diagnostics also use targeted systemd candidates.',
                       'Auditd history covers the bounded ends of the active log and first uncompressed rotation. Coverage depends on existing audit rules.',
                       'Etckeeper history uses tracked paths along the first parent. Commit timestamps record snapshots and may differ from edit times.',
                       'Historical file sources carry no journal boot ID or effective configuration values.',
                       'Cron dispatch and networkd carrier reports are taken from the bounded journal tail. Timer and mount reports describe systemd unit activity.',
                       'Podman visibility depends on its journald backend. Docker exposes only the recent local engine buffer, with no boot or service invocation ID.',
                       'A reported container restart leaves restart completion and service recovery unverified.',
                       'Kernel, driver and firmware runtime observations can predate the selected period within its retained boots. Incident links stay inside the period.',
                       'Package versions describe recorded package actions. Kernel releases, driver reports and loaded firmware revisions use separate journal evidence.',
                       'Historical nftables records and packet traces are read from the journal. Audit records and UFW labels alone do not establish a packet verdict.',
                       'Lifecycle order and package actions alone do not establish root cause or historical configuration contents.']}


def detail(row):
    from .investigation import utc

    value = {'Assessment': row['reason'], 'Time (UTC)': utc(row['realtime_us']),
             'Boot': row['boot_id'] or 'Unknown', 'Missing evidence': row['missing']}
    if row.get('container_id'):
        value['Container ID'] = row['container_id']
        value['Runtime'] = row['runtime']
        if row.get('service'):
            value['Reported service'] = row['service']
        if row['runtime'] == 'Docker':
            value['Engine evidence'] = (f"{row['source']['endpoint']} · {row['action']} · "
                                        f"epoch nanoseconds {row['source']['time_nano']}")
    if row.get('runtime_version'):
        value['Reported runtime version'] = row['runtime_version']
    if row.get('previous_runtime_version'):
        value['Earlier reported version'] = row['previous_runtime_version']
    if row.get('device'):
        value['Reported PCI device'] = row['device']
    if row.get('package_kind'):
        value['Package type'] = row['package_kind']
    if row.get('matching_boot_release'):
        value['Release reported by a later boot'] = row['matching_boot_release']
    if row.get('domain'):
        value['Change area'] = row['domain']
    if row.get('group'):
        value['Reported group'] = row['group']
    if row.get('completion'):
        value['Reported completion'] = row['completion']
    if row.get('configuration'):
        value['Reported systemd fields'] = [key+'='+item for key,item in row['configuration'].items()]
    if row.get('transaction_result'):
        value['APT transaction result'] = row['transaction_result']
    if row.get('initiator'):
        value['Reported initiating program'] = row['initiator']
    if 'transaction_start_us' in row:
        value['Transaction start (UTC)'] = utc(row['transaction_start_us'])
        value['Transaction end (UTC)'] = utc(row['transaction_end_us']) if row['transaction_end_us'] is not None else 'Unknown'
    if row['category'] in {'Package action', 'Unattended upgrade'}:
        source = row['source']
        value.update({'Source': f"{source['path']} line {source['line']}", 'Log evidence': source['message']})
        if 'previous' in row:
            value.update({'Reported previous version': row['previous'], 'Reported new version': row['new']})
        if row.get('references'):
            value['Related log evidence'] = [f"{ref['path']} line {ref['line']} | {ref['message']}"
                                             for ref in row['references']]
    elif row['category'] == 'Firewall change' and not row['boot_id']:
        source = row['source']
        value['Audit evidence'] = (f"{source['path']} · event {source['event_serial']} · "
                                   f"{source['operation']} · family {source['family']}")
    elif row['category'] == 'Firewall change':
        value['Traffic relationship'] = row['assessment']
        value['Service relationship'] = row['service_assessment']
        if row.get('packet'):
            src, sport, dst, dport = row['packet']
            value['Traced TCP flow'] = f'[{src}]:{sport} → [{dst}]:{dport}'
        if row.get('service'):
            value['Reported service'] = row['service']
    elif row['category'] == 'Auditd account change':
        source = row['source']
        value['Audit evidence'] = (f"{source['path']} · event {source['event_serial']} · "
                                   f"{source['record_type']} · {source['operation']}")
        if row['audit_login_uid'] is not None:
            value['Audit login UID'] = str(row['audit_login_uid'])
    elif row['category'] == 'Auditd configuration':
        source = row['source']
        value['Audit evidence'] = (f"{source['path']} · event {source['event_serial']} · "
                                   f"{source['syscall']} · {source['path_role']}")
    elif row['category'] == 'Etckeeper configuration':
        source = row['source']
        value['Git evidence'] = f"{source['path']} · {source['commit']} · {source['status']} · {row['component']}"
    return value


def original_records(report, row):
    failure = row.get('failure')
    links = (*row.get('journal_references', ()), *((failure,) if failure else ()))
    boot = row['boot_id'] or (links[0]['reference']['boot_id'] if links else None)
    children = {item['selected_boot']['boot_id']: item for item in report['investigations']}
    histories = report.get('system_changes', {})
    previous = row.get('previous_boot_reference')
    wanted = (*((row['source'],) if row['boot_id'] else ()), *links, *((previous,) if previous else ()))
    result = []
    for link in wanted:
        identity = link['reference']['boot_id']
        if identity != boot and link is not previous:
            continue
        child = children.get(identity, {})
        sources = {query: records for query, records, _ in journal_rows(child, child.get('journal_records', []))}
        sources['podman_events'] = histories.get('container_journal_records', {}).get(identity, [])
        sources['kernel_history'] = histories.get('kernel_journal_records', {}).get(identity, [])
        sources['firewall_history'] = histories.get('firewall_journal_records', {}).get(identity, [])
        for key in ('firewall_analysis', 'ssh_analysis'):
            sources[key] = child.get(key, {}).get('records', [])
        records = sources.get(link['query'], [])
        if type(link['index']) is int and 0 <= link['index'] < len(records):
            record = records[link['index']]
            if Evidence(link['query'], link['index'], record).link() == link:
                result.append(record)
    return result
