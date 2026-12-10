"""Read DNS configuration as seen by an explicitly selected live process."""
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import ipaddress
import os
import posixpath
import re
import stat

from .commands import CommandRunner, validate_service_unit
from .configured_container import ReplicaEvidence, discover as discover_compose_unit, select as select_configured_workload
from .journal import MAX_REALTIME_US
from .container_workload import container_identity, select as select_workload
from .http_identity import boot_identity, manager_identity, read_process, valid_invocation, within_group
from .linux import LinuxSources
from .recorded_cgroups import cgroup_path, system_unit

CONFIG_LIMIT = 8192
RESOLV_CONF = '/etc/resolv.conf'
NSSWITCH = '/etc/nsswitch.conf'
RESOLVER_TARGETS = {'/run/systemd/resolve/stub-resolv.conf', '/run/systemd/resolve/resolv.conf',
                    '/usr/lib/systemd/resolv.conf', '/run/NetworkManager/resolv.conf', '/run/resolvconf/resolv.conf'}
OPEN_PATH = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW
SCOPE = ('Current process configuration only. An application can use a private resolver, cache, or override. '
         'No request is sent and the upstream chosen for a particular name remains unverified.')


def selector(text):
    if isinstance(text, str) and re.fullmatch(r'[0-9]{1,10}', text):
        pid = int(text)
        if 0 < pid < 2**31:
            return pid, None
        raise ValueError('Use a positive local PID below 2147483648.')
    validate_service_unit(text)
    return None, text


def parse_replica_evidence(text, invocation_evidence=None):
    match = re.fullmatch(r'([0-9a-f]{64}):([0-9a-f]{32}):([0-9]{1,18})', text)
    if not match or match[2] == '0'*32 or not 0 < int(match[3]) <= MAX_REALTIME_US:
        raise ValueError('Invalid selected container journal reference.')
    replica = ReplicaEvidence(match[1], match[2], int(match[3]))
    if invocation_evidence is None:
        return replica
    if invocation_evidence == 'conflicting':
        return replace(replica, conflicting_invocations=True)
    unit, separator, invocation = invocation_evidence.rpartition(':')
    if not separator or not valid_invocation(invocation):
        raise ValueError('Invalid Compose invocation journal reference.')
    validate_service_unit(unit)
    return replace(replica, invocation=(unit, invocation))


def open_path(root, path, stack):
    directory = root
    *parents, name = path.lstrip('/').split('/')
    for part in parents:
        directory = os.open(part, OPEN_PATH | os.O_DIRECTORY, dir_fd=directory)
        stack.callback(os.close, directory)
    fd = os.open(name, OPEN_PATH, dir_fd=directory)
    stack.callback(os.close, fd)
    return fd


def configuration(root, path):
    """Read one fixed regular file within the selected root using pinned descriptors."""
    with ExitStack() as stack:
        fd = open_path(root, path, stack)
        if path == RESOLV_CONF and stat.S_ISLNK(os.fstat(fd).st_mode):
            link = os.readlink('', dir_fd=fd)
            target = posixpath.normpath(posixpath.join('/etc', link))
            if target not in RESOLVER_TARGETS or link not in {target, '..'+target}:
                raise ValueError('Resolver configuration uses an unsupported symlink target.')
            fd = open_path(root, target, stack)
            path = target
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > CONFIG_LIMIT:
            raise ValueError('Resolver configuration is not a bounded regular file.')
        with open(f'/proc/self/fd/{fd}', 'rb', opener=open_nonblocking) as stream:
            raw = stream.read(CONFIG_LIMIT + 1)
        after = os.fstat(fd)
        if len(raw) > CONFIG_LIMIT or (before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size):
            raise ValueError('Resolver configuration changed during the read or exceeds its size limit.')
        return raw.decode('utf-8'), path


def open_nonblocking(path, flags):
    return os.open(path, flags | os.O_NONBLOCK)


def nameservers(text):
    values, incomplete = [], False
    for line in text.splitlines():
        fields = re.split(r'[#;]', line, maxsplit=1)[0].split()
        if not fields or fields[0] != 'nameserver':
            continue
        try:
            if len(fields) != 2 or not re.fullmatch(r'[0-9A-Fa-f:.]{1,45}(?:%[A-Za-z0-9_.-]{1,15})?', fields[1]):
                raise ValueError('Unsupported nameserver')
            address = str(ipaddress.ip_address(fields[1]))
        except ValueError:
            incomplete = True
            continue
        if address not in values:
            if len(values) < 16:
                values.append(address)
            else:
                incomplete = True
    return values, incomplete


def nss_hosts(text):
    rows = [match[1].strip() for line in text.splitlines()
            if (match := re.fullmatch(r'\s*hosts\s*:\s*([^#]*)', line.partition('#')[0]))]
    if len(rows) == 1 and re.fullmatch(r'[a-zA-Z0-9_!\[\] =\t-]{1,256}', rows[0]):
        order = re.sub(r'\[[^\[\]]*\]', '', rows[0]).split()
        if order and all(re.fullmatch(r'[a-zA-Z0-9_-]+', item) for item in order):
            return rows[0], order
    return None, []


def configuration_status(root, path):
    try:
        text, actual = configuration(root, path)
        return text, actual, None
    except FileNotFoundError:
        return None, path, 'File unavailable.'
    except PermissionError:
        return None, path, 'Read permission unavailable.'
    except UnicodeError:
        return None, path, 'Unsupported file encoding.'
    except ValueError as error:
        return None, path, str(error)
    except OSError:
        return None, path, 'Path could not be read safely inside the process root.'


def identity(value):
    return value.st_dev, value.st_ino


@contextmanager
def process_root(pid):
    directory = f'/proc/{pid}'
    root = os.open(directory+'/root', os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        keys = (identity(os.fstat(root)), *(identity(os.stat(directory+'/ns/'+name)) for name in ('mnt', 'net')))
        yield root, keys
    finally:
        os.close(root)


def container_runtime(group):
    key = container_identity(group)
    return key[0] if key else None


def candidate(address, runtime, shared_network, path):
    if address == '127.0.0.11' and runtime == 'Docker':
        return 'Docker embedded DNS address. Forwarders are unverified.'
    if address in {'127.0.0.53', '127.0.0.54'}:
        if shared_network and path in {'/run/systemd/resolve/stub-resolv.conf', '/usr/lib/systemd/resolv.conf'}:
            return 'Configured systemd-resolved stub. Listener availability is unverified.'
        return 'systemd-resolved stub address. Its owner in this network namespace is unverified.'
    if ipaddress.ip_address(address).is_loopback:
        return 'Loopback resolver in the process network namespace. Listener identity is unverified.'
    return 'Configured nameserver address. Resolver identity and reachability are unverified.'


def collect(target, *, sources=None, runner=None, replica=None):
    report = _collect_current(target, sources=sources, runner=runner, replica=replica)
    if not replica or not replica.invocation or replica.conflicting_invocations or report.get('verified_replica'):
        return report
    unit, _ = replica.invocation
    if target is not None and target != unit:
        return report

    # The retained unit name can guide a fresh read. The historical container
    # and invocation must never count as evidence for the current workload.
    current = _collect_current(unit, sources=sources, runner=runner, compose_only=True)
    return {**current, 'reporting_replica_gap': report['reason']}


def _collect_current(target, *, sources=None, runner=None, replica=None, compose_only=False):
    automatic = target is None and replica is not None
    pid, unit = (None, None) if automatic else selector(target)
    sources = sources if sources is not None else LinuxSources()
    runner = runner if runner is not None else CommandRunner()
    observed = {'state': 'Unknown', 'target': target or 'Compose systemd service (automatic)', 'pid': pid, 'unit': unit,
                'captured_at': datetime.now(timezone.utc).isoformat(), 'scope': SCOPE}
    if replica:
        observed['requested_replica'] = replica.identifier
        if unit is None and not automatic:
            return {**observed, 'reason': 'Select the Compose systemd service to verify the reporting replica.'}
        if boot_identity(sources) != replica.boot_id:
            return {**observed, 'reason': 'The DNS report belongs to another boot or the current boot identity is unavailable.'}
    discovery = discover_compose_unit(runner, replica) if automatic else None
    if discovery:
        observed.update(compose_discovery=discovery.reason, compose_candidates=list(discovery.candidates))
        if discovery.unit is None:
            return {**observed, 'reason': discovery.reason}
        unit = discovery.unit
    manager, selection, configured = None, None, None
    inspect = getattr(runner, 'read_container_metadata', None)
    try:
        if unit:
            manager = None if replica or compose_only else manager_identity(runner, unit, ())
            main = read_process(sources, int(manager['MainPID'])) if manager and int(manager['MainPID']) else None
            if main and within_group(main.group, manager['ControlGroup']):
                selection = select_workload(main, manager['ControlGroup'], sources, read_process, process_root, inspect)
            if selection is None or not selection.runtime:
                snapshot = select_configured_workload(unit, runner, sources, read_process, process_root, replica,
                                                      compose_only=compose_only)
                if snapshot and (snapshot.recognized or selection is None):
                    configured = snapshot
                    selection = snapshot.selection
            if selection is None or selection.process is None:
                reason = ('A current Compose configuration could not be verified for this unit.' if compose_only else
                          'A current systemd main process or configured container could not be established.')
                return {**observed, 'reason': selection.reason if selection else reason}
            if discovery and (configured is None or configured.unit_fields != discovery.unit_fields
                              or configured.command != discovery.command or selection.fingerprint != (discovery.inspected,)):
                return {**observed, 'reason': 'The discovered unit configuration or replica changed before the resolver read.'}
            process = selection.process
            pid = process.pid
        else:
            process = read_process(sources, pid)
        with process_root(pid) as (root, keys):
            resolv, path, resolv_error = configuration_status(root, RESOLV_CONF)
            nss, _, nss_error = configuration_status(root, NSSWITCH)
            shared_network = keys[2] == identity(os.stat('/proc/self/ns/net'))
        with process_root(pid) as (_, current_keys):
            if keys != current_keys or process != read_process(sources, pid):
                return {**observed, 'reason': 'Process, namespaces or service invocation changed during the read.'}
        if configured:
            if configured != select_configured_workload(unit, runner, sources, read_process, process_root, replica,
                                                        compose_only=compose_only):
                return {**observed, 'reason': 'Loaded unit configuration or container metadata changed during the read.'}
            with process_root(pid) as (_, current_keys):
                if keys != current_keys:
                    return {**observed, 'reason': 'The configured workload namespace changed during the read.'}
        elif manager and (main != read_process(sources, main.pid) or manager != manager_identity(runner, unit, (main,))
                          or selection != select_workload(main, manager['ControlGroup'], sources,
                                                          read_process, process_root, inspect)):
            return {**observed, 'reason': 'Process, namespaces or service invocation changed during the read.'}
    except (OSError, ValueError, OverflowError):
        return {**observed, 'reason': 'Process identity or its configuration root could not be verified with current access.'}
    group = process.group if cgroup_path(process.group) else None
    runtime = selection.runtime if selection else container_runtime(group)
    invocation = (configured.invocation if configured else
                  manager['InvocationID'] if manager and valid_invocation(manager['InvocationID']) else None)
    boot = boot_identity(sources)
    servers, incomplete = nameservers(resolv) if resolv is not None else ([], False)
    hosts, order = nss_hosts(nss) if nss is not None else (None, [])
    if resolv is not None and not servers:
        resolv_error = 'No supported explicit nameserver entries. An implicit or application-specific resolver is possible.'
    if nss is not None and not hosts:
        nss_error = 'The hosts lookup order is absent or could not be interpreted.'
    if 'resolve' in order:
        lookup = 'NSS lists systemd-resolved via resolve. Local files, NSS rules and application overrides can change the path.'
    elif 'dns' in order:
        lookup = 'NSS lists DNS via resolv.conf. Local files, NSS rules and application overrides can change the path.'
    else:
        lookup = 'The application lookup mechanism could not be inferred from NSS.'
    return {**observed, 'state': 'Configured candidates' if servers or 'resolve' in order else 'Unknown',
            'reason': lookup, 'pid': pid, 'unit': unit or system_unit(group), 'boot_id': boot, 'invocation': invocation,
            'selected_by': 'container workload' if selection and selection.runtime else
            'systemd main PID' if manager else 'explicit local PID', 'runtime': runtime,
            'selection_evidence': selection.reason if selection else None,
            'selection_sources': list(selection.evidence) if selection else [],
            'visible_workload_processes': selection.members if selection and selection.runtime else None,
            'same_network_namespace': shared_network, 'resolv_conf': path, 'hosts_order': hosts,
            'nameservers': [{'address': address, 'meaning': candidate(address, runtime, shared_network, path)}
                            for address in servers], 'resolv_error': resolv_error, 'nss_error': nss_error,
            'incomplete_nameservers': incomplete,
            **({'matched_compose_invocation': list(replica.invocation)} if replica and replica.invocation else {}),
            **({'verified_replica': [replica.identifier, replica.boot_id, replica.realtime_us]} if replica else {})}


def with_journal(report, case):
    if case is None:
        return report
    from .dns_investigation import invocation_selector, replica_selector

    row = case['evidence'][0]
    reference = row['reference']
    if 'replica' in row:
        replica = row['replica']
        chosen = replica_selector(case)
        if chosen and report.get('verified_replica') == list(chosen):
            relation = 'The journal’s full container ID matches this running Compose replica. Earlier DNS configuration remains unverified.'
        else:
            relation = 'Current resolver configuration could not be attributed to the reporting replica.'
        invocation = invocation_selector(case)
        invocation_note = None
        historical_compose = {}
        if invocation == 'conflicting':
            invocation_note = 'Retained journal records disagree about the systemd invocation.'
        elif invocation:
            unit, _, identity = invocation.rpartition(':')
            historical_compose = {'Historical Compose service': unit, 'Historical invocation': identity,
                                  'Historical boot': reference['boot_id']}
            if report.get('matched_compose_invocation') == [unit, identity] and chosen and report.get('verified_replica') == list(chosen):
                invocation_note = f'The journal and the loaded service agree on {unit}, invocation {identity}.'
            else:
                invocation_note = f'The retained journal associates the replica with {unit}, invocation {identity}.'
        return {**report, 'historical_compose': historical_compose, 'historical_relation': relation, 'journal_nameserver': case.get('server'),
                'historical_resolver': case.get('historical_resolver'),
                'replica_journal_basis': replica['reason'], 'journal_container_id': replica.get('identifier'),
                'journal_container_name': replica.get('name'), 'compose_invocation_note': invocation_note}
    boot, unit, invocation = (report.get(key) for key in ('boot_id', 'unit', 'invocation'))
    if boot and boot == reference['boot_id'] and unit == case['unit'] and invocation and invocation == case['invocation']:
        relation = 'Same service invocation as the selected journal report. Earlier configuration and the exact reporting process remain unverified.'
    else:
        relation = 'The selected process configuration cannot be tied to the historical DNS report.'
    return {**report, 'historical_relation': relation, 'journal_nameserver': case.get('server')}


def detail(report):
    from .dns_investigation import historical_resolver_detail

    fields = dict(report.get('historical_compose', {}))
    if report.get('compose_invocation_note'):
        fields['Compose invocation evidence'] = report['compose_invocation_note']
    fields.update(historical_resolver_detail(report.get('historical_resolver')))
    fields.update({'Assessment': report['state'], 'Target': report['target'], 'Observed at (UTC)': report['captured_at'],
                   'Scope': report['scope'], 'What it means': report['reason']})
    if report.get('compose_discovery'):
        fields['Compose service discovery'] = report['compose_discovery']
    if report.get('compose_candidates'):
        fields['Matching Compose units'] = report['compose_candidates']
    if 'selected_by' in report:
        fields.update({'Process': f"PID {report['pid']} ({report['selected_by']})", 'Current service': report['unit'] or 'Unknown',
                       'Current invocation': report['invocation'] or 'Unknown', 'Container evidence': report['runtime'] or 'Unknown',
                       'Network namespace': 'Same as FaultLens' if report['same_network_namespace'] else 'Separate from FaultLens',
                       'Process resolver file': report['resolv_conf'], 'NSS hosts order': report['hosts_order'] or 'Unknown'})
        fields['Configured nameservers'] = [f"{row['address']} | {row['meaning']}" for row in report['nameservers']] or ['Unknown']
        if report.get('selection_evidence'):
            fields['Process selection'] = report['selection_evidence']
        if report.get('selection_sources'):
            fields['What ties the container to the service'] = report['selection_sources']
    notes = [report[key] for key in ('resolv_error', 'nss_error') if report.get(key)]
    if report.get('incomplete_nameservers'):
        notes.append('Some nameserver entries could not be interpreted or exceeded the display limit.')
    if notes:
        fields['Configuration coverage'] = notes
    if report.get('historical_relation'):
        fields['Relation to journal report'] = report['historical_relation']
    if report.get('reporting_replica_gap'):
        fields['Why the reporting replica could not be verified'] = report['reporting_replica_gap']
    if report.get('journal_nameserver') and not report.get('historical_resolver'):
        fields['Server reported in journal'] = report['journal_nameserver']
    if report.get('journal_container_id'):
        fields['Reporting container ID'] = report['journal_container_id']
    elif report.get('requested_replica'):
        fields['Selected container ID'] = report['requested_replica']
    if report.get('replica_journal_basis'):
        fields['Replica journal evidence'] = report['replica_journal_basis']
    if report.get('journal_container_name'):
        fields['Container name in journal'] = report['journal_container_name']
    return fields
