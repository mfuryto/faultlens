"""Attribute a live container configuration context to a systemd invocation."""
from contextlib import ExitStack
from dataclasses import dataclass
import os
import re
import stat

from . import container_metadata as metadata
from .http_identity import Process, within_group
from .recorded_cgroups import cgroup_path

MAX_PROCESSES = 4096
MAX_WORKLOAD_PROCESSES = 64
MAX_LOOKUPS = 4
ID = metadata.ID
LAUNCHERS = {'docker': 'Docker', 'podman': 'Podman', 'conmon': 'Podman', 'docker-compose': 'Docker'}
FLAG_OPTIONS = {'--rm', '-i', '--interactive', '-t', '--tty', '-d', '--detach', '--init', '--replace', '--privileged',
                '--read-only', '-P', '--publish-all', '-it', '-ti'}
VALUE_OPTIONS = {'--name', '--network', '--net', '--label', '-l', '--env', '-e', '--env-file', '--volume', '-v',
                 '--mount', '--user', '-u', '--publish', '-p', '--cgroup-parent', '--hostname', '-h',
                 '--log-driver', '--log-opt', '--restart', '--workdir', '-w', '--entrypoint', '--pod',
                 '--cgroups', '--sdnotify', '--pull', '--stop-timeout', '--userns', '--security-opt', '--annotation'}


@dataclass(frozen=True)
class Selection:
    process: Process | None
    reason: str
    runtime: str | None = None
    members: int = 0
    evidence: tuple[str, ...] = ()
    fingerprint: tuple[metadata.Metadata, ...] = ()


def container_identities(group):
    if not cgroup_path(group):
        return set()
    identities = set()
    for part in group.split('/'):
        if match := re.fullmatch(rf'docker-({ID})\.scope', part):
            identities.add(('Docker', match[1]))
        if match := re.fullmatch(rf'libpod-({ID})(?:\.scope)?', part):
            identities.add(('Podman', match[1]))
    identities.update(('Docker', value) for value in re.findall(rf'(?:^|/)docker/({ID})(?=/|$)', group))
    return identities


def container_identity(group):
    identities = container_identities(group)
    return next(iter(identities)) if len(identities) == 1 else None


def process_ids():
    with os.scandir('/proc') as entries:
        for entry in entries:
            if re.fullmatch(r'[1-9][0-9]{0,9}', entry.name) and int(entry.name) < 2**31:
                yield int(entry.name)


def runtime_executable(pid):
    try:
        path = os.readlink(f'/proc/{pid}/exe')
        meta = os.stat(f'/proc/{pid}/exe')
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    if meta.st_uid == 0 and not meta.st_mode & 0o022 and path.startswith(('/usr/bin/', '/bin/', '/usr/libexec/', '/usr/lib/')):
        return path.rsplit('/', 1)[-1]
    return None


def launch_identity(args, executable, read_cid):
    if not args or executable not in LAUNCHERS or executable == 'docker-compose':
        return None
    runtime = LAUNCHERS[executable]
    args = args[1:]
    if executable == 'conmon':
        values = [args[i+1] for i, arg in enumerate(args[:-1]) if arg in {'-c', '--cid'}]
        values.extend(arg.removeprefix('--cid=') for arg in args if arg.startswith('--cid='))
        return (runtime, values[0]) if len(values) == 1 and re.fullmatch(ID, values[0]) else None
    if args[:1] == ['container']:
        args = args[1:]
    if args[:1] in (['start'], ['attach']):
        explicit = [arg for arg in args[1:] if arg not in {'--attach', '-a', '--interactive', '-i', '--'}]
        return (runtime, explicit[0]) if len(explicit) == 1 and metadata.REFERENCE.fullmatch(explicit[0]) else None
    if args[:1] != ['run']:
        return None
    cidfiles, names = [], []
    index = 1
    while index < len(args) and args[index].startswith('-') and args[index] != '--':
        flag, equals, value = args[index].partition('=')
        if flag in FLAG_OPTIONS:
            index += 1
            continue
        if flag not in VALUE_OPTIONS and flag != '--cidfile':
            return None
        if not equals:
            index += 1
            if index >= len(args):
                return None
            value = args[index]
        if flag == '--cidfile':
            cidfiles.append(value)
        elif flag == '--name':
            names.append(value)
        index += 1
    if index < len(args) and len(cidfiles) == 1:
        if identifier := read_cid(cidfiles[0]):
            return runtime, identifier
    if index < len(args) and args[index] != '--' and len(names) == 1 and metadata.REFERENCE.fullmatch(names[0]):
        return runtime, names[0]
    return None


def cidfile(pid, path, root_of):
    if not re.fullmatch(r'/run(?:/[A-Za-z0-9_.-]{1,128}){1,12}', path):
        return None
    parts = path.split('/')[1:]
    if any(part in {'.', '..'} for part in parts):
        return None
    try:
        owner = os.stat(f'/proc/{pid}').st_uid
        with root_of(pid) as (root, _), ExitStack() as stack:
            directory = root
            for part in parts[:-1]:
                directory = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
                stack.callback(os.close, directory)
                meta = os.fstat(directory)
                if meta.st_uid not in {0, owner} or meta.st_mode & 0o022:
                    return None
            fd = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            stack.callback(os.close, fd)
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid not in {0, owner} or meta.st_mode & 0o022 or meta.st_size > 65:
                return None
            with open(f'/proc/self/fd/{fd}', 'rb') as stream:
                value = stream.read(66).strip().decode('ascii')
            return value if re.fullmatch(ID, value) else None
    except (OSError, ValueError):
        return None


def metadata_workload(sources, inspected, runtime, by_pid, containers):
    key = runtime, inspected.identifier
    init = by_pid.get(inspected.pid)
    if init is None:
        return [], 'The runtime PID was absent from the live process inventory.'
    resolved = container_identities(init.group)
    if resolved == {key}:
        return containers[key], 'The runtime PID has the matching full container ID in its process group.'
    if resolved or key in containers:
        return [], 'The runtime PID disagrees with live container process groups.'
    if not metadata.private_init(sources, init.pid) or not metadata.start_matches(sources, init.start_ticks, inspected.started):
        return [], 'Without a matching process group, the runtime PID needs a matching start time and private PID namespace.'
    # A private init anchors descendants even when the runtime ID is absent from cgroups.
    children = {}
    for process in by_pid.values():
        children.setdefault(process.parent_pid, []).append(process)
    workload, visited = [init], {init.pid}
    for process in workload:
        for child in children.get(process.pid, ()):
            if (child.pid in visited or child.start_ticks < process.start_ticks or
                    container_identities(child.group) - {key} or len(workload) >= MAX_WORKLOAD_PROCESSES):
                return [], 'A conflicting or oversized descendant tree prevents runtime PID attribution.'
            visited.add(child.pid)
            workload.append(child)
    return workload, 'The runtime PID is init in a private PID namespace and matches the runtime start time.'


def inventory(sources, read_process, main=None):
    processes, incomplete = [], False
    pids = process_ids()
    try:
        for index, pid in enumerate(pids):
            if index >= MAX_PROCESSES:
                return [], 'The process limit was reached before container ownership could be resolved.'
            try:
                processes.append(main if main and pid == main.pid else read_process(sources, pid))
            except (FileNotFoundError, ProcessLookupError):
                continue
            except (OSError, ValueError):
                incomplete = True
    finally:
        pids.close()
    return processes, 'Process inventory coverage is incomplete.' if incomplete else None


def verify_members(workload, sources, read_process, root_of):
    if not workload or len(workload) > MAX_WORKLOAD_PROCESSES:
        return 'The container workload process coverage is incomplete.'
    contexts = set()
    try:
        for process in workload:
            with root_of(process.pid) as (_, keys):
                contexts.add(keys)
                if process != read_process(sources, process.pid):
                    return 'A container process changed during discovery.'
    except (OSError, ValueError):
        return 'A process root or namespace in this container could not be verified.'
    if len(contexts) != 1:
        return 'Processes in the container have different roots or namespaces. The resolver context is ambiguous.'
    return None


def select(main, service_group, sources, read_process, root_of, inspect=None):
    processes, incomplete = inventory(sources, read_process, main)
    if not processes and incomplete:
        return Selection(None, incomplete)
    if not any(process.pid == main.pid for process in processes):
        return Selection(None, 'The systemd main process disappeared during container discovery.')
    anchored, references, direct_evidence = {}, [], {}
    launcher_seen = False
    containers = {}
    for process in processes:
        owned = within_group(process.group, service_group)
        if key := container_identity(process.group):
            containers.setdefault(key, []).append(process)
            if owned:
                anchored[key] = 0
                direct_evidence[key] = 'The container process group is inside the systemd service process group.'
        if not owned:
            continue
        executable = runtime_executable(process.pid)
        if executable not in LAUNCHERS:
            continue
        launcher_seen = True
        try:
            raw = sources.read(f'/proc/{process.pid}/cmdline', limit=16384)
            args = raw.rstrip('\0').split('\0')
            key = launch_identity(args, executable, lambda path: cidfile(process.pid, path, root_of))
            if key and process == read_process(sources, process.pid) and executable == runtime_executable(process.pid):
                launched = args[1:2] == ['run'] or args[1:3] == ['container', 'run']
                lower_bound = process.start_ticks if launched else 0
                references.append((key, lower_bound, process))
        except (OSError, ValueError):
            incomplete = True
    observed, associations, errors = {}, {}, []
    by_pid = {row.pid: row for row in processes}
    group_members = containers.copy()
    for (runtime, reference), lower_bound, launcher in references:
        key = runtime, reference
        if re.fullmatch(ID, reference) and key in containers:
            anchored[key] = min(anchored.get(key, lower_bound), lower_bound)
            direct_evidence.setdefault(key, f'The active launcher at PID {launcher.pid} references full container ID {reference}.')
            continue
        if inspect is None:
            errors.append('Local runtime metadata was unavailable for the launcher reference.')
            continue
        try:
            request = runtime, reference, metadata.launcher_owner(sources, launcher.pid)
            if request not in observed:
                if len(observed) >= MAX_LOOKUPS:
                    return Selection(None, 'The local container metadata lookup limit was reached.')
                observed[request] = metadata.parse(inspect(*request), reference)
            record, error = observed[request]
            if error:
                errors.append(error)
                continue
            if runtime == 'Podman' and request[2] and metadata.launcher_owner(sources, record.pid) != request[2]:
                errors.append('The rootless Podman runtime PID does not have the same effective user as the launcher.')
                continue
            members, reason = metadata_workload(sources, record, runtime, by_pid, group_members)
            if not members or record.pid == launcher.pid:
                errors.append(reason if not members else 'The runtime PID points back to the launcher.')
                continue
            key = runtime, record.identifier
            if key in associations and record != associations[key][0]:
                return Selection(None, 'Local runtime metadata reported conflicting identities for the container.')
            containers[key] = members
            anchored[key] = min(anchored.get(key, lower_bound), lower_bound)
            associations[key] = record, reason, reference, launcher.pid
        except (OSError, ValueError):
            errors.append('The launcher or runtime PID could not be verified using local process evidence.')
    if len(anchored) > 1:
        return Selection(None, 'Several Docker or Podman containers are tied to this service. The workload is ambiguous.')
    if errors:
        return Selection(None, errors[0])
    if not anchored:
        if launcher_seen:
            return Selection(None, 'A container launcher was found, but its running workload could not be tied to this service.')
        return Selection(main, 'The systemd main process was selected. A container workload could not be established.')
    (runtime, identifier), lower_bound = next(iter(anchored.items()))
    workload = containers.get((runtime, identifier), [])
    if incomplete or not workload or len(workload) > MAX_WORKLOAD_PROCESSES:
        return Selection(None, 'The container is tied to this service, but its workload process coverage is incomplete.')
    if any(process.start_ticks < lower_bound for process in workload):
        return Selection(None, 'The recorded container was already running before this launcher started.')
    if error := verify_members(workload, sources, read_process, root_of):
        return Selection(None, error)
    association = associations.get((runtime, identifier))
    if association:
        record, reason, reference, launcher_pid = association
        return Selection(by_pid[record.pid], 'Local runtime metadata and process evidence support this workload.',
                         runtime, len(workload),
                         (f'The service launcher at PID {launcher_pid} references {reference}.',
                          f'{runtime} reported {record.name} ({record.identifier}) with running PID {record.pid}.', reason,
                          'The launcher’s engine endpoint was not observed. Its runtime configuration can differ from the default local socket.'),
                         (record,))
    payload = min(workload, key=lambda process: (process.start_ticks, process.pid))
    return Selection(payload, 'A full container ID ties the service to this workload. Visible container processes share the same configuration context.',
                     runtime, len(workload), (direct_evidence[(runtime, identifier)],))
