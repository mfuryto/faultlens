"""Attribute a live HTTP connection using bounded local socket and systemd evidence."""

from dataclasses import dataclass
from ipaddress import ip_address
import json
import os
import re
import time

from .commands import (CommandRunner, HTTP_PROBE_FIELD, HTTP_PROBE_JOURNAL_ROWS, HTTP_SERVICE_PROPERTIES,
                       HTTP_SOCKET_FIELD, HTTP_WORKER_JOURNAL_ROWS, HTTP_WRITTEN_FIELD)
from .journal import BOOT_ID, INVOCATION_ID, reject_constant, unique_object
from .linux import LinuxSources
from .network_context import owners
from .processes import process_relationship
from .recorded_cgroups import cgroup_path, system_unit

CONNECTED = {'ESTAB', 'FIN-WAIT-1', 'FIN-WAIT-2', 'CLOSE-WAIT', 'CLOSING', 'LAST-ACK'}
MAX_ANCESTORS = 8
IDENTITY_TIMEOUT_SECONDS = 3
WRITE_RECEIPT_GRACE_US = 1_000_000


@dataclass(frozen=True)
class Process:
    pid: int
    parent_pid: int
    start_ticks: int
    group: str | None


@dataclass(frozen=True)
class InvocationEvidence:
    identity: str | None
    reason: str
    ancestry: tuple[Process, ...] = ()


@dataclass(frozen=True)
class ResponseProbe:
    token: str
    status: int
    sent_us: int
    received_us: int


@dataclass(frozen=True)
class ResponseWriter:
    process: Process
    invocation_times: dict[str, int]


@dataclass(frozen=True)
class WriterLookup:
    reason: str
    writer: ResponseWriter | None = None
    owner_scope_conflict: bool = False
    competing_claim: bool = False


def socket_endpoint(value):
    """Return a canonical address and port for a transport or an ss row."""
    address, port = value
    address = ip_address(address)
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address), port


def socket_owners(runner, server, client):
    result = runner.read_http_peer(server, client)
    if result.state != 'completed' or result.returncode != 0:
        return None, 'The local TCP owner query was unavailable.'
    try:
        rows = [row for row in owners(result.stdout) if row['protocol'] == 'tcp' and row['state'] in CONNECTED
                and socket_endpoint((row['local']['address'], row['local']['port'])) == server
                and socket_endpoint((row['peer']['address'], row['peer']['port'])) == client]
    except ValueError:
        return None, 'The local TCP owner output could not be verified.'
    if len(rows) != 1 or not rows[0]['owners']:
        return None, 'The server socket or its owner was no longer visible or access was limited.'
    holders = {}
    for owner in rows[0]['owners']:
        holders.setdefault(owner['pid'], set()).add(owner['fd'])
    return holders, None


def read_process(sources, pid):
    parent, start = process_relationship(sources.read(f'/proc/{pid}/stat', limit=4096), pid)
    unified, named = set(), set()
    for row in sources.read(f'/proc/{pid}/cgroup', limit=8192).splitlines():
        hierarchy, controllers, path = row.split(':', 2)
        if 'name=systemd' in controllers.split(','):
            named.add(path)
        elif hierarchy == '0' and not controllers:
            unified.add(path)
    paths = named or unified
    group = next(iter(paths)) if len(paths) == 1 else None
    return Process(pid, parent, start, group)


def socket_link(pid, fd):
    link = os.readlink(f'/proc/{pid}/fd/{fd}')
    if not re.fullmatch(r'socket:\[[1-9][0-9]{0,19}\]', link):
        raise ValueError('Descriptor is no longer a socket')
    return link


def socket_processes(sources, holders):
    links = {socket_link(pid, fd) for pid, fds in holders.items() for fd in fds}
    if len(links) != 1:
        return None
    return links.pop(), tuple(read_process(sources, pid) for pid in sorted(holders))


def within_group(group, root):
    return cgroup_path(group) and (group == root or group.startswith(root + '/'))


def manager_identity(runner, unit, processes):
    result = runner.read_http_service(unit)
    if result.state != 'completed' or result.returncode != 0:
        return None
    fields = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition('=')
        if not separator or key not in HTTP_SERVICE_PROPERTIES or key in fields:
            return None
        fields[key] = value
    if (set(fields) != set(HTTP_SERVICE_PROPERTIES) or fields['Id'] != unit
            or not cgroup_path(root := fields['ControlGroup']) or system_unit(root) != unit
            or not all(within_group(process.group, root) for process in processes)
            or not re.fullmatch(r'[0-9]{1,10}', fields['MainPID']) or int(fields['MainPID']) >= 2**31
            or not all(re.fullmatch(r'[0-9]{1,20}', fields[key]) for key in
                       ('InactiveExitTimestampMonotonic', 'ExecMainStartTimestampMonotonic'))):
        return None
    return fields


def boot_identity(sources):
    try:
        boot = sources.read('/proc/sys/kernel/random/boot_id', limit=64).strip().replace('-', '')
        if BOOT_ID.fullmatch(boot) and boot != '0' * 32:
            return boot
    except (OSError, ValueError):
        pass
    return None


def birth_bounds(sources, ticks):
    """Bound the monotonic start using procfs boot-time ticks and the current suspend gap."""
    try:
        offsets = {tuple(row.split()) for row in sources.read('/proc/self/timens_offsets', limit=256).splitlines()}
        if offsets != {('monotonic', '0', '0'), ('boottime', '0', '0')}:
            return None
        hz = os.sysconf('SC_CLK_TCK')
        if not 0 < hz <= 1_000_000:
            return None
        before = time.monotonic_ns()
        boot_now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        after = time.monotonic_ns()
    except (OSError, ValueError):
        return None
    start_ns = ticks * 1_000_000_000 // hz
    if start_ns > boot_now or boot_now < before:
        return None
    # At birth the elapsed suspend time could be anywhere between zero and the current gap.
    start_min_us = (start_ns - (boot_now - before)) // 1000
    start_max_us = ((ticks + 1) * 1_000_000 + hz - 1) // hz
    return start_min_us, min(start_max_us, after // 1000)


def worker_lineage(sources, process, main_pid, root):
    """Read a short same-cgroup ancestry chain ending at the manager's main PID."""
    seen = {process.pid}
    chain = []
    for _ in range(MAX_ANCESTORS):
        parent = process.parent_pid
        if parent <= 1 or parent in seen:
            break
        try:
            ancestor = read_process(sources, parent)
        except (OSError, ValueError):
            break
        if not within_group(ancestor.group, root) or ancestor.start_ticks > process.start_ticks:
            break
        chain.append(ancestor)
        if parent == main_pid:
            return tuple(chain)
        seen.add(parent)
        process = ancestor
    return ()


def valid_invocation(value):
    return isinstance(value, str) and INVOCATION_ID.fullmatch(value) and value != '0' * 32


def journal_invocations(runner, unit, process, boot, after_us):
    """Read only credential-bearing records from this live PID and cgroup."""
    read = runner.read_http_worker_identity(unit, process.pid, boot)
    if read.state != 'completed' or read.returncode != 0:
        return {}
    found = {}
    try:
        rows = read.stdout.splitlines()
        if len(rows) > HTTP_WORKER_JOURNAL_ROWS:
            return {}
        until_us = time.monotonic_ns() // 1000
        for row in rows:
            value = json.loads(row, object_pairs_hook=unique_object, parse_constant=reject_constant)
            if not isinstance(value, dict):
                return {}
            timestamp = value.get('__MONOTONIC_TIMESTAMP')
            identity = value.get('_SYSTEMD_INVOCATION_ID')
            if (value.get('_PID') == str(process.pid) and value.get('_BOOT_ID') == boot
                    and value.get('_TRANSPORT') in ('journal', 'syslog') and value.get('_SYSTEMD_UNIT') == unit
                    and value.get('_SYSTEMD_CGROUP') == process.group and valid_invocation(identity)
                    and isinstance(timestamp, str) and re.fullmatch(r'[0-9]{1,20}', timestamp)
                    and after_us <= int(timestamp) <= until_us):
                stamp = int(timestamp)
                found[identity] = min(stamp, found.get(identity, stamp))
    except (ValueError, RecursionError):
        return {}
    return found


def response_writer(runner, sources, processes, link, probe, boot):
    """Correlate a server-side write report with this request and accepted socket."""
    read = runner.read_http_response_writer(probe.token, boot)
    if read.state != 'completed' or read.returncode != 0:
        return WriterLookup('The request-specific journal lookup was unavailable.')
    rows = read.stdout.splitlines()
    if len(rows) > HTTP_PROBE_JOURNAL_ROWS:
        return WriterLookup('The request-specific journal lookup exceeded its record limit.')
    scope = {str(process.pid): process for process in processes}
    inode = link.removeprefix('socket:[').removesuffix(']')
    cutoff = min(time.monotonic_ns() // 1000, probe.received_us + WRITE_RECEIPT_GRACE_US)
    matches = {}
    bounds = {}
    status_conflict = False
    try:
        for row in rows:
            item = json.loads(row, object_pairs_hook=unique_object, parse_constant=reject_constant)
            if not isinstance(item, dict):
                raise ValueError('Invalid journal record')
            if (item.get(HTTP_PROBE_FIELD) != probe.token or item.get(HTTP_WRITTEN_FIELD) != '1'
                    or item.get(HTTP_SOCKET_FIELD) != inode or item.get('_BOOT_ID') != boot
                    or item.get('_TRANSPORT') != 'journal'):
                continue
            timestamp = item.get('__MONOTONIC_TIMESTAMP')
            if (not isinstance(timestamp, str) or not re.fullmatch(r'[0-9]{1,20}', timestamp)
                    or not probe.sent_us <= (stamp := int(timestamp)) <= cutoff):
                continue
            pid = item.get('_PID')
            process = scope.get(pid) if isinstance(pid, str) else None
            if item.get('HTTP_RESPONSE_STATUS_CODE') != str(probe.status):
                status_conflict = True
                continue
            if process is None or not cgroup_path(process.group) or item.get('_SYSTEMD_CGROUP') != process.group:
                return WriterLookup('A response-write record conflicts with the observed socket owners.', owner_scope_conflict=True)
            unit = system_unit(process.group)
            if unit and item.get('_SYSTEMD_UNIT') != unit:
                return WriterLookup('The response-write record conflicts with the socket owner’s systemd unit.',
                                    owner_scope_conflict=True)
            if pid not in bounds:
                bounds[pid] = birth_bounds(sources, process.start_ticks)
            if not bounds[pid] or bounds[pid][1] > stamp:
                return WriterLookup('The response-write record could not be tied to this lifetime of the process PID.',
                                    owner_scope_conflict=True)
            identities = matches.setdefault(pid, {})
            invocation = item.get('_SYSTEMD_INVOCATION_ID')
            if valid_invocation(invocation):
                identities[invocation] = min(stamp, identities.get(invocation, stamp))
    except (ValueError, RecursionError):
        return WriterLookup('The request-specific journal output could not be verified.')
    if status_conflict:
        return WriterLookup('A response-write record conflicts with the observed HTTP status.', competing_claim=True)
    if len(matches) > 1:
        return WriterLookup('Several processes reported writing the same response on this socket.', competing_claim=True)
    if not matches:
        return WriterLookup('No matching response-write record was retained for this request and socket.')
    pid, invocations = next(iter(matches.items()))
    return WriterLookup('A native journal record identified the response writer for this request and socket.',
                        ResponseWriter(scope[pid], invocations))


def corroborate_kernel_writer(sources, processes, link, writer, journal):
    process = next((process for process in processes if process.pid == writer.pid), None)
    try:
        ticks_per_second = os.sysconf('SC_CLK_TCK')
    except (OSError, ValueError):
        ticks_per_second = 0
    if (not process or link != f'socket:[{writer.inode}]' or not 0 < ticks_per_second <= 1_000_000
            or process.start_ticks != writer.start_boottime_ns * ticks_per_second // 1_000_000_000
            or not birth_bounds(sources, process.start_ticks)):
        return WriterLookup('The kernel writer could not be tied to the verified socket and process lifetime.',
                            owner_scope_conflict=True)
    if journal:
        if journal.owner_scope_conflict or journal.competing_claim or (journal.writer and journal.writer.process != process):
            return WriterLookup('The kernel trace and journal evidence disagree about the response writer.',
                                owner_scope_conflict=True)
        if journal.writer:
            return WriterLookup('The kernel trace and native journal agree on the writer of the final HTTP headers.',
                                journal.writer)
    return WriterLookup('The verified process wrote the TCP byte range of the final HTTP headers.',
                        ResponseWriter(process, {}))


def process_invocation(runner, sources, process, unit, manager, boot, response_invocations=None):
    identity = manager['InvocationID']
    active = manager['ActiveState'] in {'active', 'reloading'}
    main_pid = int(manager['MainPID'])
    if active and main_pid == process.pid:
        if valid_invocation(identity):
            return InvocationEvidence(
                identity, 'The socket owner matched the systemd main PID and invocation ID in repeated observations.')
        return InvocationEvidence(None, 'Systemd did not report a valid invocation ID for the main PID.')

    chain = ()
    journal_times = dict(response_invocations or {})
    started_in_current_run = False
    earlier_run_cutoff = 0
    if bounds := birth_bounds(sources, process.start_ticks):
        earliest, latest = bounds
        activated = int(manager['InactiveExitTimestampMonotonic'])
        main_started = int(manager['ExecMainStartTimestampMonotonic'])
        earlier_run_cutoff = min(activated, main_started)
        started_in_current_run = earlier_run_cutoff > 0 and max(activated, main_started) < earliest
        if active and started_in_current_run and valid_invocation(identity):
            chain = worker_lineage(sources, process, main_pid, manager['ControlGroup'])
        if boot and process.pid > 1:
            for invocation, stamp in journal_invocations(runner, unit, process, boot, latest).items():
                journal_times[invocation] = min(stamp, journal_times.get(invocation, stamp))
    if len(journal_times) > 1 or (chain and journal_times and identity not in journal_times):
        return InvocationEvidence(None, 'Process ancestry or trusted worker journal records identified conflicting invocations.')
    if journal_times and valid_invocation(identity):
        journal_id, stamp = next(iter(journal_times.items()))
        # A surviving worker can still log from a reused cgroup after the next invocation starts.
        fits_timing = started_in_current_run if journal_id == identity else stamp < earlier_run_cutoff
        if fits_timing:
            return InvocationEvidence(
                journal_id,
                'Trusted journal metadata and activation timing identified the invocation of this live worker PID and cgroup.')
        return InvocationEvidence(None, 'The worker journal could not distinguish this invocation from a previous use of the service cgroup.')
    if chain:
        return InvocationEvidence(
            identity, 'The worker was born during this invocation and its stable process ancestry reached the systemd main PID.',
            chain)
    return InvocationEvidence(None, 'The socket owner had no stable main PID, worker ancestry or trusted journal link to an invocation.')


def trace(server, client, *, runner=None, sources=None, probe=None, kernel=None):
    """Prefer a verified response writer and fall back to stable socket ownership."""
    runner = runner or CommandRunner()
    sources = sources or LinuxSources()
    deadline = time.monotonic() + IDENTITY_TIMEOUT_SECONDS
    result = {'unit': None, 'pid': None, 'pids': (), 'owner_evidence': (), 'invocation_id': None,
              'boot_id': None, 'manager_confirmed': False, 'sender_pid': None, 'sender_evidence': None}

    def conclude(reason):
        return {**result, 'reason': reason}

    holders, reason = socket_owners(runner, server, client)
    if holders is None:
        return conclude(reason)
    result['pids'] = tuple(sorted(holders))
    shared = len(holders) > 1
    try:
        observed = socket_processes(sources, holders)
        if observed is None:
            return conclude('The reported descriptors could not be verified as the same accepted socket.')
        link, processes = observed
        units = {process.pid: system_unit(process.group) for process in processes}
        boot = boot_identity(sources)
        lookup = None
        if shared and probe:
            if time.monotonic() >= deadline:
                return conclude('The identity check timed out before the response writer could be checked.')
            if boot:
                lookup = response_writer(runner, sources, processes, link, probe, boot)
            else:
                lookup = WriterLookup('The local boot ID was unavailable for the response-write lookup.')
        if kernel and kernel.writer:
            lookup = corroborate_kernel_writer(sources, processes, link, kernel.writer, lookup)
        sender = lookup.writer if lookup else None
        candidates = (sender.process,) if sender else processes
        distinct_units = {units[process.pid] for process in candidates}
        unit = next(iter(distinct_units)) if len(distinct_units) == 1 else None
        manager = manager_identity(runner, unit, candidates) if unit else None
        observations = {}
        if manager:
            for process in candidates:
                if time.monotonic() >= deadline:
                    return conclude('The identity check timed out before all socket owners could be checked.')
                response_invocations = sender.invocation_times if sender else None
                observations[process.pid] = process_invocation(runner, sources, process, unit, manager, boot,
                                                               response_invocations)
        if time.monotonic() >= deadline:
            return conclude('The identity check timed out before socket ownership could be rechecked.')
        same_manager = manager and manager == manager_identity(runner, unit, candidates)
        if time.monotonic() >= deadline:
            return conclude('The identity check timed out before socket ownership could be rechecked.')
        again, _ = socket_owners(runner, server, client)
        if again is None or again.keys() != holders.keys() or socket_processes(sources, again) != observed:
            return conclude('Socket ownership, process identity or cgroup could not be rechecked.')
        evidence = []
        for process in processes:
            observation = observations.get(process.pid) if same_manager else None
            if observation and observation.ancestry:
                chain = worker_lineage(sources, process, int(manager['MainPID']), manager['ControlGroup'])
                if observation.ancestry != chain:
                    observation = InvocationEvidence(None, 'The process ancestry changed while socket ownership was checked.')
            evidence.append({'pid': process.pid, 'unit': units[process.pid],
                             'invocation_id': observation.identity if observation else None,
                             'reason': observation.reason if observation else None})
    except (OSError, ValueError):
        return conclude('A reported socket owner exited or its process details were unavailable.')

    if not shared:
        result['pid'] = processes[0].pid
    if sender:
        result['sender_pid'] = sender.process.pid
    result['sender_evidence'] = lookup.reason if lookup else None
    result['unit'] = unit
    result['owner_evidence'] = evidence
    if lookup and lookup.owner_scope_conflict:
        return conclude('The response writer evidence could not be reconciled. The response invocation is unverified.')
    if not unit:
        if sender:
            return conclude('The response writer had no supported system service cgroup.')
        if shared and len(distinct_units - {None}) > 1:
            return conclude('The socket was shared across different system service cgroups. The process that sent the response is unverified.')
        return conclude('At least one reported socket owner had no supported system service cgroup.')
    if not manager:
        if sender:
            return conclude('The response writer’s cgroup named this service. Systemd could not corroborate it.')
        return conclude('The socket owner cgroup named this service. The system manager did not corroborate all owners.')
    result.update(manager_confirmed=True, boot_id=boot)
    if not same_manager:
        return conclude('Systemd did not report a stable invocation and process context for the socket owners.')
    if sender:
        owner = next(row for row in evidence if row['pid'] == sender.process.pid)
        identity = owner['invocation_id']
        if len(sender.invocation_times) > 1 or (identity and sender.invocation_times and identity not in sender.invocation_times):
            return conclude('The response writer was identified, but its journal and live invocation evidence conflict.')
        result['invocation_id'] = identity
        return conclude(owner['reason'])
    if not shared:
        result['invocation_id'] = evidence[0]['invocation_id']
        return conclude(evidence[0]['reason'])
    invocations = {owner['invocation_id'] for owner in evidence}
    if len(invocations - {None}) > 1:
        return conclude('Reported socket owners belong to different invocations. The process that sent the response is unverified.')
    if None in invocations:
        return conclude('At least one reported socket owner could not be linked to an invocation.')
    result['invocation_id'] = invocations.pop()
    return conclude('All reported socket owners matched one invocation. The process that sent the response is unverified.')


def compare(observed, target):
    if not observed['manager_confirmed']:
        return 'Uncertain | The responding system service could not be confirmed.'
    if observed['unit'] != target['unit']:
        if observed.get('sender_pid'):
            return 'Different service | The response writer belongs to another service. An upstream service is unverified.'
        return 'Different service | The local socket belongs to another service. An upstream service is unverified.'
    if target.get('boot_id') and observed['boot_id'] and observed['boot_id'] != target['boot_id']:
        return 'Different boot | The live response belongs to a later or separate boot.'
    if not observed['invocation_id'] or not target.get('invocation_id') or not observed['boot_id'] or not target.get('boot_id'):
        return 'Same service | The link to a specific invocation in the selected journal is unverified.'
    if observed['invocation_id'] != target['invocation_id']:
        if observed.get('sender_pid'):
            return 'Different invocation | The response writer belongs to a different invocation from the selected journal.'
        return 'Different invocation | Socket ownership points to a different invocation from the selected journal.'
    if observed.get('sender_pid'):
        return 'Same invocation | The response writer matches the selected journal invocation.'
    if len(observed.get('pids', ())) > 1:
        return 'Same invocation | All reported socket owners match the selected journal invocation.'
    return 'Same invocation | The current responder matches the selected journal invocation.'
