"""Read bounded audit and etckeeper observations without opening configuration contents."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import re

from .journal import CLOCK_MAPPING_TOLERANCE_US, INVALID_CONFIGURATION, MAX_REALTIME_US
from .systemd_changes import WINDOW_US

AUDIT_PATHS = ('/var/log/audit/audit.log', '/var/log/audit/audit.log.1')
ETCKEEPER = '/etc/.git'
MAX_COMMITS = 64
AUDIT_RECORD = re.compile(r'type=(SYSCALL|PATH) msg=audit\(([0-9]{1,12})\.([0-9]{3}):([0-9]{1,12})\): (.{1,4096})')
AUDIT_FIELD = re.compile(r'([A-Za-z][A-Za-z0-9_]*)=("[^"]*"|[^" ]+)(?: +|$)')
ACCOUNT_EVENTS = {
    'ADD_USER': ('User creation', 'useradd', ('add-user', 'adding user')),
    'DEL_USER': ('User deletion', 'userdel', ('delete-user', 'deleting user entries')),
    'ADD_GROUP': ('Group creation', 'groupadd', ('add-group', '')),
    'DEL_GROUP': ('Group deletion', 'groupdel', ('delete-group', '')),
}
MEMBERSHIP_EVENTS = {'add-user-to-group': 'Group membership addition',
                     'delete-user-from-group': 'Group membership removal'}
ACCOUNT_RECORD = re.compile(
    r"type=(ADD_USER|DEL_USER|ADD_GROUP|DEL_GROUP|USER_MGMT) msg=audit\(([0-9]{1,12})\.([0-9]{3}):"
    r"([0-9]{1,12})\): (.{1,1024}) msg='(.{1,3072})'"
)
ACCOUNT_NAME = re.compile(r'[a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,126}\$?')
OID = re.compile(r'[0-9a-f]{40}(?:[0-9a-f]{24})?')
# Linux x86-64 and arm64 syscall numbers. Open flags are logged in hexadecimal.
SYSCALLS = {
    'c000003e': {'2': 'open', '76': 'truncate', '82': 'rename', '85': 'creat',
                 '87': 'unlink', '257': 'openat', '263': 'unlinkat', '264': 'renameat', '316': 'renameat2'},
    'c00000b7': {'35': 'unlinkat', '38': 'renameat', '45': 'truncate',
                 '56': 'openat', '276': 'renameat2'},
}
GIT_STATUS = {'A': 'Added', 'M': 'Modified', 'D': 'Deleted', 'T': 'Type changed'}

CRON_SPOOL = re.compile(r'/var/spool/cron/(?:crontabs/|(?!crontabs$))([a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,126}\$?)')
CONFIG_DOMAINS = (
    ('Account and group configuration', {'/etc/passwd', '/etc/group', '/etc/shadow', '/etc/gshadow',
                                         '/etc/subuid', '/etc/subgid', '/etc/login.defs'}, ()),
    ('Sudo policy', {'/etc/sudoers', '/etc/sudo.conf'}, ('/etc/sudoers.d/',)),
    ('Authentication configuration', {'/etc/pam.conf', '/etc/ssh/sshd_config', '/etc/sssd/sssd.conf',
                                       '/etc/krb5.conf', '/etc/nsswitch.conf'},
     ('/etc/pam.d/', '/etc/security/', '/etc/ssh/sshd_config.d/', '/etc/sssd/conf.d/')),
    ('Scheduled jobs', {'/etc/crontab', '/etc/anacrontab'}, ('/etc/cron.d/', '/etc/cron.hourly/',
     '/etc/cron.daily/', '/etc/cron.weekly/', '/etc/cron.monthly/')),
    ('Network configuration', {'/etc/network/interfaces', '/etc/resolv.conf', '/etc/hosts',
                               '/etc/systemd/resolved.conf', '/etc/NetworkManager/NetworkManager.conf'},
     ('/etc/network/interfaces.d/', '/etc/systemd/network/', '/etc/systemd/resolved.conf.d/',
      '/etc/netplan/', '/etc/NetworkManager/system-connections/', '/etc/NetworkManager/conf.d/')),
    ('Storage and mount configuration', {'/etc/fstab', '/etc/crypttab', '/etc/mdadm.conf',
                                         '/etc/mdadm/mdadm.conf', '/etc/multipath.conf'},
     ('/etc/fstab.d/', '/etc/multipath/conf.d/')),
)


def config_path(value):
    return (value.startswith('/etc/') and len(value) <= 512 and value.isprintable()
            and all(part not in {'', '.', '..', '.git', '.etckeeper'} for part in value[5:].split('/')))


def change_domain(path):
    for domain, exact, prefixes in CONFIG_DOMAINS:
        if path in exact or path.startswith(prefixes):
            return domain
    if path.startswith('/etc/systemd/system/'):
        components = path.removeprefix('/etc/systemd/system/').split('/')
        if any(component.endswith(('.timer', '.timer.d', '.timer.wants')) for component in components):
            return 'Scheduled jobs'
        if any(component.endswith(('.mount', '.mount.d', '.automount', '.automount.d')) for component in components):
            return 'Storage and mount configuration'
    if CRON_SPOOL.fullmatch(path):
        return 'Scheduled jobs'
    return None


def fields(text):
    result = {}
    position = 0
    while position < len(text):
        match = AUDIT_FIELD.match(text, position)
        if not match or match[1] in result:
            return {}
        result[match[1]] = match[2]
        position = match.end()
    return result


def audit_name(value):
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    if len(value) <= 1024 and re.fullmatch(r'(?:[0-9a-fA-F]{2})+', value):
        try:
            return bytes.fromhex(value).decode()
        except UnicodeError:
            pass
    return ''


def audit_operation(call, file):
    if call.get('success') != 'yes' or not re.fullmatch(r'[0-9]{1,12}', call.get('exit', '')):
        return None
    syscall = SYSCALLS.get(call.get('arch'), {}).get(call.get('syscall'))
    role = file.get('nametype')
    if syscall in {'rename', 'renameat', 'renameat2', 'unlink', 'unlinkat'}:
        if role in {'CREATE', 'DELETE'}:
            return syscall, True
    elif syscall in {'creat', 'truncate'} and role in {'NORMAL', 'CREATE'}:
        return syscall, True
    elif syscall in {'open', 'openat'} and role in {'NORMAL', 'CREATE'}:
        flag = call.get('a1' if syscall == 'open' else 'a2', '')
        if re.fullmatch(r'[0-9a-fA-F]{1,16}', flag):
            flags = int(flag, 16)
            if (role == 'CREATE' and flags & 0x40) or (flags & 0x200 and (flags & 3) in {1, 2}):
                return syscall, True
            if (flags & 3) in {1, 2}:
                return syscall, False
    return None


def audit_rows(text, path, since, until):
    groups = defaultdict(list)
    for number, line in enumerate(text.split('\n'), 1):
        # ENRICHED audit logs append translated fields after the group separator.
        match = AUDIT_RECORD.fullmatch(line.partition('\x1d')[0])
        if match:
            kind, seconds, millis, serial, payload = match.groups()
            stamp = int(seconds) * 1_000_000 + int(millis) * 1000
            if since <= stamp <= until:
                groups[stamp, serial].append((kind, fields(payload), number))
    rows = []
    incomplete = 0
    for (stamp, serial), records in groups.items():
        calls = [(record, number) for kind, record, number in records if kind == 'SYSCALL']
        paths = [(record, number) for kind, record, number in records if kind == 'PATH']
        if not paths:
            continue
        if len(calls) != 1:
            incomplete += 1
            continue
        call, call_number = calls[0]
        count = call.get('items', '')
        if not re.fullmatch(r'[1-9][0-9]?', count) or {file.get('item') for file, _ in paths} != {
                str(index) for index in range(int(count))} or len(paths) != int(count):
            incomplete += 1
            continue
        for file, number in paths:
            name = audit_name(file.get('name', ''))
            operation = audit_operation(call, file)
            if not operation or not (config_path(name) or CRON_SPOOL.fullmatch(name)):
                continue
            syscall, changed = operation
            rows.append({'category': 'Auditd configuration', 'change': 'Audited file operation',
                         'component': name, 'domain': change_domain(name), 'realtime_us': stamp, 'boot_id': None,
                         'completion': ('Successful configuration file operation' if changed else
                                        'Opened for writing · modification unverified'),
                         'confirmed_change': changed,
                         'source': {'path': path, 'event_serial': serial, 'retained_path_row': number,
                                    'retained_syscall_row': call_number, 'syscall': syscall,
                                    'path_role': file['nametype']}})
    return rows, incomplete


def account_rows(text, path, since, until):
    for number, line in enumerate(text.split('\n'), 1):
        match = ACCOUNT_RECORD.fullmatch(line.partition('\x1d')[0])
        if not match:
            continue
        kind, seconds, millis, serial, outer, inner = match.groups()
        stamp = int(seconds) * 1_000_000 + int(millis) * 1000
        if not since <= stamp <= until:
            continue
        membership = kind == 'USER_MGMT'
        change, program, operations = (None, None, MEMBERSHIP_EVENTS) if membership else ACCOUNT_EVENTS[kind]
        # Older shadow-utils writes multiword operations without quotes and uses
        # an empty operation for the terminal groupadd/groupdel record.
        prefixes = [(f'op={value} ', operation) for operation in operations
                    for value in (operation, f'"{operation}"')]
        matched = next(((prefix, operation) for prefix, operation in prefixes if inner.startswith(prefix)), None)
        if matched is None:
            continue
        prefix, operation = matched
        payload = fields(inner[len(prefix):])
        if 'op' in payload or payload.get('res') not in ('success', 'failed'):
            continue
        group = None
        if membership:
            group = audit_name(payload.get('grp', ''))
            if not ACCOUNT_NAME.fullmatch(group) or 'new_group' in payload:
                continue
            change = MEMBERSHIP_EVENTS[operation]
        if not operation:
            if payload.get('exe') not in {f'"/{directory}/{program}"' for directory in ('sbin', 'usr/sbin')}:
                continue
            operation = operations[0]
        name = audit_name(payload.get('acct', ''))
        identity = payload.get('id', '')
        if ACCOUNT_NAME.fullmatch(name) and 'id' not in payload:
            component = name
        elif 'acct' not in payload and re.fullmatch(r'[0-9]{1,10}', identity) and int(identity) < 4294967295:
            component = ('UID ' if (membership or kind.endswith('USER')) else 'GID ') + str(int(identity))
        else:
            continue
        audit_uid = fields(outer).get('auid', '')
        actor = int(audit_uid) if re.fullmatch(r'[0-9]{1,10}', audit_uid) and int(audit_uid) < 4294967295 else None
        outcome = payload['res']
        yield {'category': 'Auditd account change', 'change': change, 'component': component,
               'realtime_us': stamp, 'boot_id': None,
               'completion': 'Audit reported success' if outcome == 'success' else 'Audit reported failure',
               'audit_login_uid': actor, 'group': group, 'assessment': 'Uncertain',
               'reason': 'Audit records the operation result. Its relationship to the incident is unverified.',
               'missing': 'Boot identity, effective account state and evidence linking the operation to an incident.',
               'source': {'path': path, 'event_serial': serial, 'retained_row': number,
                          'record_type': kind, 'operation': operation, 'outcome': outcome}}


def etckeeper_rows(text, since, until):
    if not text:
        return [], False
    if not text.startswith('\x00\x1e'):
        raise ValueError('Invalid Git history framing')
    commits = text[2:].split('\x00\x1e')
    rows = []
    for commit in commits[:MAX_COMMITS]:
        oid, clock, parents, body = commit.split('\x00', 3)
        if not OID.fullmatch(oid) or not re.fullmatch(r'[0-9]{1,12}', clock) or any(
                not OID.fullmatch(parent) for parent in parents.split()):
            raise ValueError('Invalid Git commit metadata')
        stamp = int(clock) * 1_000_000
        if stamp > MAX_REALTIME_US:
            raise ValueError('Invalid Git timestamp')
        if not parents or not since <= stamp <= until:
            continue
        items = body.removeprefix('\n').rstrip('\x00').split('\x00') if body.strip('\x00') else []
        if len(items) % 2:
            raise ValueError('Incomplete Git path list')
        for status, path in zip(items[::2], items[1::2]):
            name = '/etc/' + path
            if status in GIT_STATUS and config_path(name):
                rows.append({'category': 'Etckeeper configuration', 'change': 'Committed configuration change',
                             'component': name, 'domain': change_domain(name), 'realtime_us': stamp, 'boot_id': None,
                             'completion': GIT_STATUS[status] + ' in commit', 'confirmed_change': True,
                             'source': {'path': ETCKEEPER, 'commit': oid, 'status': status}})
    return rows, len(commits) > MAX_COMMITS


def collect(reader, runner, since, until):
    coverage = {}
    rows = []
    if since is None or until is None:
        return rows, dict.fromkeys((*AUDIT_PATHS, ETCKEEPER), 'No bounded wall-clock window')
    seen = set()
    for path in AUDIT_PATHS:
        try:
            text, clipped = reader.read_tail(path, 262144)
        except (OSError, ValueError, AttributeError, KeyError):
            coverage[path] = 'Missing, unreadable or unsupported'
            continue
        parsed, incomplete = audit_rows(text, path, since, until)
        for row in parsed:
            key = (row['realtime_us'], row['source']['event_serial'], row['component'],
                   row['source']['syscall'], row['source']['path_role'])
            if key not in seen:
                seen.add(key)
                rows.append(row)
        for row in account_rows(text, path, since, until):
            source = row['source']
            key = (row['realtime_us'], source['event_serial'], source['record_type'], row['component'],
                   source['operation'], source['outcome'], row['group'], row['audit_login_uid'])
            if key not in seen:
                seen.add(key)
                rows.append(row)
        messages = []
        if clipped:
            messages.append('byte limit or partial line')
        if incomplete:
            messages.append(f'{incomplete} incomplete audit events')
        coverage[path] = 'Partial · '+', '.join(messages) if messages else 'Read'
    read_history = getattr(runner, 'read_etckeeper_history', None)
    result = read_history() if read_history else None
    if result is None or result.state != 'completed' or result.returncode != 0:
        reason = 'no history reader' if result is None else result.state
        if reason == 'completed':
            reason = 'Git could not read the retained repository history'
        coverage[ETCKEEPER] = 'Unavailable · '+reason
    else:
        try:
            parsed, clipped = etckeeper_rows(result.stdout, since, until)
            rows.extend(parsed)
            coverage[ETCKEEPER] = 'Partial · commit limit reached' if clipped else 'Read'
        except ValueError:
            coverage[ETCKEEPER] = 'Unavailable · invalid Git history output'
    return rows, coverage


def relate(rows, contexts):
    """Require exact path, explicit unit identity, boot anchors and ordered journal evidence."""
    rows = [row for row in rows if row['category'] != 'Auditd account change']
    diagnostics = defaultdict(list)
    times = defaultdict(list)
    boot_times = defaultdict(list)
    for row in rows:
        times[row['category'], row['component']].append(row['realtime_us'])
    for stamps in times.values():
        stamps.sort()
    for records, failures, journal in contexts:
        boot = journal[0]['reference']['boot_id'] if journal else None
        boot_times[boot].extend(entry['reference']['realtime_us'] for entry in journal)
        for diagnostic in records:
            if diagnostic.record['metadata']['message_id'] != INVALID_CONFIGURATION:
                continue
            fields = diagnostic.record.get('unit_metadata', {})
            path, unit = fields.get('CONFIG_FILE', ''), fields.get('UNIT', '')
            domain = change_domain(path)
            supported_unit = (unit.endswith('.service')
                              or unit.endswith('.timer') and domain == 'Scheduled jobs'
                              or unit.endswith(('.mount', '.automount')) and domain == 'Storage and mount configuration')
            if config_path(path) and supported_unit:
                diagnostics[path].append((diagnostic, failures.get(unit, []), journal, boot))

    for row in rows:
        stamp = row['realtime_us']
        related = [(diagnostic, failures, journal, boot)
                   for diagnostic, failures, journal, boot in diagnostics.get(row['component'], ())
                   if abs(diagnostic.reference['realtime_us'] - stamp) <= WINDOW_US]
        row.update(assessment='Uncertain', failure=None,
                   reason='No nearby systemd configuration diagnostic names this exact path and a supported unit.',
                   missing='Evidence of the effective settings and how they affected the failed operation.')
        if len(related) != 1:
            if related:
                row['reason'] = 'Multiple nearby unit diagnostics name this path.'
            continue
        diagnostic, failures, journal, boot = related[0]
        observed = diagnostic.reference
        unit = diagnostic.record['unit_metadata']['UNIT']
        row['journal_references'] = [diagnostic.link()]
        row['reason'] = f'Systemd reported a configuration issue for {unit} at this path. The change-to-failure sequence is unverified.'
        if not row['confirmed_change'] or not 0 < observed['realtime_us'] - stamp <= WINDOW_US:
            continue
        candidates = [failure for failure in failures if 0 < failure.scope[1] - diagnostic.scope[1] <= WINDOW_US]
        if len(candidates) != 1:
            continue
        failure = candidates[0]
        failed = failure.reference
        invocation = diagnostic.record['unit_metadata'].get('INVOCATION_ID')
        failed_invocation = failure.record['unit_metadata'].get('INVOCATION_ID')
        if invocation and failed_invocation and invocation != failed_invocation:
            row['reason'] = 'The configuration diagnostic and the failure identify different unit invocations.'
            continue
        if (failed['realtime_us'] <= observed['realtime_us'] or
                abs((failed['realtime_us']-observed['realtime_us']) -
                    (failure.scope[1]-diagnostic.scope[1])) > CLOCK_MAPPING_TOLERANCE_US):
            row['reason'] = 'Journal wall time and monotonic time disagree around the failure.'
            continue
        row['failure'] = failure.link()
        prior = [entry['reference'] for entry in journal
                 if 0 <= stamp-entry['reference']['realtime_us'] <= WINDOW_US
                 and entry['reference']['monotonic_us'] < diagnostic.scope[1]]
        anchor = max(prior, key=lambda ref: ref['realtime_us'], default=None)
        changes = times[row['category'], row['component']]
        competing = (bisect_right(changes, observed['realtime_us']) -
                     bisect_left(changes, observed['realtime_us']-WINDOW_US))
        if (anchor is None or competing != 1 or boot != diagnostic.scope[0] or
                any(anchor['realtime_us'] <= time <= failed['realtime_us']
                    for other, stamps in boot_times.items() if other != boot for time in stamps) or
                abs((observed['realtime_us']-anchor['realtime_us']) -
                    (diagnostic.scope[1]-anchor['monotonic_us'])) > CLOCK_MAPPING_TOLERANCE_US):
            row['reason'] = 'The file and unit match, but the retained boot chronology or change identity is ambiguous.'
            continue
        row['assessment'] = 'Supported sequence'
        row['reason'] = (f'A recorded change preceded a systemd diagnostic naming the exact file and {unit}, '
                         'followed by a failure for that unit in the same journal boot. The settings that caused the failure remain unverified.')
