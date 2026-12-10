"""Resolve exited Compose and Quadlet launchers from loaded systemd configuration."""
from dataclasses import dataclass
import json
import posixpath
import re
import time

from . import container_metadata as metadata
from .commands import CONTAINER_UNIT_PROPERTIES, validate_service_unit
from .container_workload import Selection, container_identity, inventory, metadata_workload, verify_members
from .http_identity import valid_invocation
from .journal import bounded_structure, reject_constant, unique_object

PROJECT = re.compile(r'[a-z0-9][a-z0-9_-]{0,127}')
PATH = re.compile(r'/?[A-Za-z0-9_.@/-]{1,254}')
GENERATOR = re.compile(r'/run/systemd/generator(?:\.early|\.late)?/')
COMPOSE_FILES = {'compose.yaml', 'compose.yml', 'docker-compose.yaml', 'docker-compose.yml'}
DETACHED_FLAGS = {'-d', '--detach', '--remove-orphans', '--no-deps', '--wait', '--force-recreate'}
MAX_CONTAINERS = 32
MAX_SERVICE_UNITS = 128
DISCOVERY_SECONDS = 8


@dataclass(frozen=True)
class Definition:
    runtime: str
    name: str
    service: str = ''
    directory: str = ''
    files: tuple[str, ...] = ()


@dataclass(frozen=True)
class Snapshot:
    selection: Selection
    invocation: str = ''
    unit_fields: tuple = ()
    command: tuple = ()
    recognized: bool = False


@dataclass(frozen=True)
class ReplicaEvidence:
    identifier: str
    boot_id: str
    realtime_us: int
    invocation: tuple[str, str] | None = None
    conflicting_invocations: bool = False


@dataclass(frozen=True)
class Discovery:
    reason: str
    candidates: tuple[str, ...] = ()
    unit: str | None = None
    unit_fields: tuple = ()
    command: tuple = ()
    inspected: metadata.Metadata | None = None


def path_at(value, directory):
    if not PATH.fullmatch(value) or '..' in value.split('/') or not directory.startswith('/'):
        raise ValueError('Unsupported local path')
    return posixpath.normpath(posixpath.join(directory, value))


def compose_definition(args, directory, allow_attached=False):
    options = {'-p': 'project', '--project-name': 'project', '-f': 'file', '--file': 'file', '--project-directory': 'directory'}
    values, files = {}, []
    index = 0
    while index < len(args) and args[index].startswith('-'):
        flag, equals, value = args[index].partition('=')
        kind = options.get(flag)
        if not kind or kind in values:
            raise ValueError('Unsupported Compose project options')
        if not equals:
            index += 1
            if index == len(args):
                raise ValueError('Missing Compose option value')
            value = args[index]
        if kind == 'file':
            files.append(path_at(value, directory))
        else:
            values[kind] = value
        index += 1
    project = values.get('project', '')
    if (project and not PROJECT.fullmatch(project)) or index == len(args):
        raise ValueError('The Compose project or operation is unsupported')
    operation, *arguments = args[index:]
    if operation == 'up' and (allow_attached or {'-d', '--detach'} & set(arguments)):
        services = []
        arguments = iter(arguments)
        for value in arguments:
            if value in DETACHED_FLAGS:
                continue
            if value == '--scale' or value.startswith('--scale='):
                scale = next(arguments, '') if value == '--scale' else value.removeprefix('--scale=')
                if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}=[0-9]{1,6}', scale):
                    raise ValueError('The Compose scale option is unsupported')
                continue
            services.append(value)
        arguments = services
    elif operation != 'start':
        raise ValueError('Unsupported Compose operation')
    if len(arguments) > 1 or any(not metadata.REFERENCE.fullmatch(value) for value in arguments):
        raise ValueError('Multiple or unsupported Compose service selectors')
    if 'directory' in values:
        directory = path_at(values['directory'], directory)
    elif files:
        directory = posixpath.dirname(files[0])
    if not directory.startswith('/') or (not project and directory == '/') or len(files) > 8:
        raise ValueError('The Compose project directory or files are unresolved')
    return Definition('Docker', project, arguments[0] if arguments else '', directory, tuple(files))


def definition(fields, argv, allow_attached=False):
    binary, *args = argv
    if binary in {'/usr/bin/docker', '/bin/docker'} and args[:1] == ['compose']:
        return compose_definition(args[1:], fields['WorkingDirectory'] or '/', allow_attached)
    if binary in {'/usr/bin/docker-compose', '/usr/local/bin/docker-compose'}:
        return compose_definition(args, fields['WorkingDirectory'] or '/', allow_attached)
    if fields['SourcePath'].endswith('.container'):
        if (not PATH.fullmatch(fields['SourcePath']) or not fields['SourcePath'].startswith('/')
                or not GENERATOR.match(fields['FragmentPath']) or posixpath.basename(fields['FragmentPath']) != fields['Id']
                or binary not in {'/usr/bin/podman', '/bin/podman'} or args[:1] != ['run']):
            raise ValueError('The generated Quadlet container command is unsupported')
        prefix = args[1:3]
        if prefix[:1] == ['--name'] and len(prefix) == 2:
            name = prefix[1]
            remainder = args[3:]
        elif prefix and prefix[0].startswith('--name='):
            name = prefix[0].removeprefix('--name=')
            remainder = args[2:]
        else:
            raise ValueError('The generated Quadlet container name is unresolved')
        if not metadata.REFERENCE.fullmatch(name) or any(x == '--name' or x.startswith('--name=') for x in remainder):
            raise ValueError('The generated Quadlet container name is ambiguous')
        return Definition('Podman', name)
    return None


def manager_fields(result, unit):
    if result.state != 'completed' or result.returncode != 0 or len(result.stdout.encode()) > 8192:
        raise ValueError('Loaded systemd properties are unavailable')
    fields = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition('=')
        if not separator or key not in CONTAINER_UNIT_PROPERTIES or key in fields:
            raise ValueError('Ambiguous systemd properties')
        fields[key] = value
    if set(fields) != set(CONTAINER_UNIT_PROPERTIES) or fields['Id'] != unit:
        raise ValueError('The loaded systemd unit identity could not be verified')
    return fields


def command_rows(result):
    if result.state != 'completed' or result.returncode != 0 or len(result.stdout.encode()) > 32768:
        raise ValueError('The loaded ExecStart is unavailable')
    value = json.loads(result.stdout, object_pairs_hook=unique_object, parse_constant=reject_constant)
    bounded_structure(value)
    if (not isinstance(value, dict) or value.get('type') != 'a(sasbttttuii)' or not isinstance(value.get('data'), list)):
        raise ValueError('The loaded ExecStart could not be inspected')
    return value['data']


def command_record(rows):
    if len(rows) != 1:
        raise ValueError('The loaded ExecStart is ambiguous')
    row = rows[0]
    if (not isinstance(row, list) or len(row) != 10 or not isinstance(row[1], list) or not 1 <= len(row[1]) <= 128
            or not all(isinstance(arg, str) and len(arg) <= 1024 and all(char.isprintable() for char in arg) for arg in row[1])
            or row[0] != row[1][0] or row[2] is not False or any(type(item) is not int or item < 0 for item in row[3:])):
        raise ValueError('The loaded ExecStart is unsupported')
    return (row[0], tuple(row[1]), *row[2:])


def is_compose(rows):
    for row in rows:
        if (not isinstance(row, list) or len(row) != 10 or not isinstance(row[0], str)
                or not isinstance(row[1], list) or not all(isinstance(arg, str) for arg in row[1])):
            raise ValueError('Malformed loaded ExecStart')
        if row[0] in {'/usr/bin/docker-compose', '/usr/local/bin/docker-compose'} or (
                row[0] in {'/usr/bin/docker', '/bin/docker'} and 'compose' in row[1][1:]):
            return True
    return False


def launcher_end(fields, target, command, replica):
    if (fields['LoadState'] != 'loaded' or fields['ActiveState'] != 'active' or fields['NeedDaemonReload'] != 'no'
            or fields['RootDirectory'] or fields['RootImage'] or not valid_invocation(fields['InvocationID'])):
        raise ValueError('The loaded unit configuration or active invocation is uncertain')
    start, mono_start, end, mono_end, launcher_pid, code, status = command[3:]
    activation = fields['InactiveExitTimestampMonotonic']
    completed = mono_start <= mono_end and start <= end and (code, status) == (1, 0)
    attached = (replica is not None and target.runtime == 'Docker' and end == mono_end == code == status == 0
                and fields['MainPID'] == str(launcher_pid))
    if (not re.fullmatch(r'[1-9][0-9]{0,19}', activation) or not 0 < int(activation) <= mono_start
            or not start or not launcher_pid or not (completed or attached)):
        raise ValueError('A successful completed launcher for this invocation could not be verified')
    return end if completed else replica.realtime_us


def within_launcher_interval(inspected, start, finish, replica):
    started = int(inspected.started.timestamp() * 1_000_000) if inspected.started else 0
    created = int(inspected.created.timestamp() * 1_000_000) if replica and inspected.created else started
    if replica and not 0 < started <= replica.realtime_us:
        raise ValueError('The replica restarted after the DNS report or its current start time is unknown')
    return start <= created <= min(finish, started)


def compose_matches(target, labels):
    project, service, raw_files, directory, oneoff = metadata.COMPOSE_LABELS
    if (target.name and labels.get(project) != target.name) or (target.service and labels.get(service) != target.service):
        return False
    if labels.get(oneoff, '').lower() == 'true':
        return False
    actual_directory = labels.get(directory, '')
    if actual_directory.startswith('/') and actual_directory != target.directory:
        return False
    files = tuple(labels.get(raw_files, '').split(','))
    if (labels.get(oneoff, '').lower() != 'false' or not PROJECT.fullmatch(labels.get(project, ''))
            or not metadata.REFERENCE.fullmatch(labels.get(service, ''))
            or actual_directory != target.directory or not all(PATH.fullmatch(path) and path.startswith('/') for path in files)):
        raise ValueError('Compose labels do not verify a regular project service and its file paths')
    if target.files:
        return files == target.files
    return len(files) == 1 and posixpath.dirname(files[0]) == target.directory and posixpath.basename(files[0]) in COMPOSE_FILES


def compose_reference(result, target, replica=None):
    if result.state != 'completed' or result.returncode != 0 or len(result.stdout.encode()) > 262144:
        raise ValueError('The local Docker Compose inventory is unavailable')
    value = json.loads(result.stdout, object_pairs_hook=unique_object, parse_constant=reject_constant)
    bounded_structure(value)
    if not isinstance(value, list) or len(value) > MAX_CONTAINERS:
        raise ValueError('The Compose container inventory exceeded its bound')
    matches = {}
    for row in value:
        if not isinstance(row, dict) or not isinstance(row.get('Id'), str) or not re.fullmatch(metadata.ID, row['Id']):
            raise ValueError('Malformed Docker container inventory')
        labels = metadata.compose_labels(row.get('Labels'))
        if row.get('State') == 'running' and compose_matches(target, dict(labels)):
            if row['Id'] in matches and matches[row['Id']] != labels:
                raise ValueError('Conflicting labels for the same Compose container ID')
            matches[row['Id']] = labels
    if replica:
        if replica.identifier not in matches:
            raise ValueError('The reporting container ID was not among the running replicas matching this Compose unit')
        return replica.identifier, matches[replica.identifier], len(matches)
    if len(matches) != 1:
        raise ValueError('Several running Compose containers match the unit' if matches else
                         'No running Compose container matched the project, service and configuration paths')
    identifier, labels = next(iter(matches.items()))
    return identifier, labels, 1


def active_units(result):
    if result.state != 'completed' or result.returncode != 0 or len(result.stdout.encode()) > 65536:
        raise ValueError('The active systemd service list could not be read')
    units = []
    for line in result.stdout.splitlines():
        fields = line.split(maxsplit=4)
        if not fields:
            continue
        if len(fields) < 4 or fields[1:3] != ['loaded', 'active']:
            raise ValueError('The active systemd service list is incomplete or unsupported')
        units.append(validate_service_unit(fields[0]))
        if len(units) > MAX_SERVICE_UNITS:
            raise ValueError('The active systemd service discovery limit was reached')
    if len(set(units)) != len(units):
        raise ValueError('The active systemd service list contains duplicate units')
    return tuple(sorted(units))


def discover(runner, replica):
    """Find a unique loaded direct Compose command that matches the reporting container."""
    deadline = time.monotonic() + DISCOVERY_SECONDS
    try:
        inspected, error = metadata.parse(runner.read_container_metadata('Docker', replica.identifier, 0), replica.identifier)
        if error:
            raise ValueError(error.rstrip('.'))
        labels = dict(inspected.labels)
        target_project, target_service, config_files, directory, oneoff = metadata.COMPOSE_LABELS
        if (not PROJECT.fullmatch(labels.get(target_project, '')) or not metadata.REFERENCE.fullmatch(labels.get(target_service, ''))
                or not labels.get(config_files) or not labels.get(directory) or labels.get(oneoff, '').lower() != 'false'):
            raise ValueError('The reporting container does not have complete regular Compose service labels')
        if inspected.started is None or int(inspected.started.timestamp() * 1_000_000) > replica.realtime_us:
            raise ValueError('The reporting replica restarted after the DNS report or its current start time is unknown')
        units = active_units(runner.read_active_service_units())
    except (OSError, ValueError, OverflowError, AttributeError) as error:
        reason = str(error) if type(error) is ValueError else 'Automatic Compose service discovery could not read local metadata'
        return Discovery(reason.rstrip('.') + '.')

    matches, possible, gaps = {}, set(), []
    for unit in units:
        if time.monotonic() >= deadline:
            return Discovery('The service discovery time limit was reached. Enter the Compose service if you know it.', tuple(sorted(possible)))
        try:
            rows = command_rows(runner.read_container_exec(unit))
            if not is_compose(rows):
                continue
            command = command_record(rows)
            fields = manager_fields(runner.read_container_unit(unit), unit)
            target = definition(fields, command[1], allow_attached=True)
            if target is None or not compose_matches(target, labels):
                continue
            possible.add(unit)
            finish = launcher_end(fields, target, command, replica)
            if within_launcher_interval(inspected, command[3], finish, replica):
                matches[unit] = tuple(fields.items()), command
            else:
                possible.remove(unit)
        except (OSError, ValueError, OverflowError, RecursionError):
            gaps.append(unit)

    candidates = tuple(sorted(possible))
    if replica.conflicting_invocations:
        return Discovery('Retained journal records link this container to conflicting systemd invocations.', candidates)
    if len(matches) > 1 and not replica.invocation:
        return Discovery('Several loaded systemd units match the reporting Compose replica. No retained invocation resolves them.', candidates)
    try:
        if active_units(runner.read_active_service_units()) != units:
            return Discovery('The active systemd service list changed during discovery.', candidates)
    except (OSError, ValueError):
        return Discovery('The active systemd service list could not be confirmed.', candidates)
    if replica.invocation:
        unit, invocation = replica.invocation
        if unit not in matches or dict(matches[unit][0])['InvocationID'] != invocation:
            return Discovery('The journal’s service and invocation could not be matched to a current eligible Compose unit.', candidates)
        fields, command = matches[unit]
        return Discovery(f'The selected service {unit} and invocation {invocation} match the loaded Compose candidate.',
                         candidates, unit, fields, command, inspected)
    if gaps:
        return Discovery(f'Could not rule out other service definitions. Unresolved active units: {len(gaps)}.', candidates)
    if not matches:
        return Discovery('No loaded direct Compose service matched the replica’s labels and launcher interval.')
    unit, (fields, command) = next(iter(matches.items()))
    return Discovery('One loaded Compose service matched the replica’s Compose labels and launcher interval.',
                     candidates, unit, fields, command, inspected)


def select(unit, runner, sources, read_process, root_of, replica=None, *, compose_only=False):
    read_unit = getattr(runner, 'read_container_unit', None)
    read_exec = getattr(runner, 'read_container_exec', None)
    if read_unit is None or read_exec is None:
        return None
    recognized = False
    try:
        fields = manager_fields(read_unit(unit), unit)
        recognized = fields['SourcePath'].endswith('.container')
        command = command_record(command_rows(read_exec(unit)))
        argv = command[1]
        recognized |= argv[0] in {'/usr/bin/docker-compose', '/usr/local/bin/docker-compose'} or (
            argv[0] in {'/usr/bin/docker', '/bin/docker'} and argv[1:2] == ('compose',))
        target = definition(fields, command[1], allow_attached=replica is not None)
        if target is None or (compose_only and target.runtime != 'Docker'):
            return None
        finish = launcher_end(fields, target, command, replica)
        if replica and target.runtime != 'Docker':
            raise ValueError('The reporting Docker ID requires a matching Compose service definition')
        if replica and replica.invocation and replica.invocation != (unit, fields['InvocationID']):
            raise ValueError('The selected unit or invocation disagrees with the retained journal evidence')
        user = fields['User']
        if user not in ('', 'root') and not re.fullmatch(r'[0-9]{1,10}', user):
            raise ValueError('The local runtime owner could not be verified')
        owner = 0 if user in ('', 'root') else int(user)
        if target.runtime == 'Docker':
            lookup = (target.name, target.service) if target.name else ('', target.service, target.directory)
            reference, listed_labels, eligible = compose_reference(runner.read_compose_containers(*lookup), target, replica)
        else:
            reference, listed_labels = target.name, ()
        inspected, error = metadata.parse(runner.read_container_metadata(target.runtime, reference, owner), reference)
        if error:
            raise ValueError(error.rstrip('.'))
        if (target.runtime == 'Docker' and inspected.labels != listed_labels or
                target.runtime == 'Podman' and inspected.name != target.name):
            raise ValueError('Container metadata contradicts the loaded unit configuration')
        if not within_launcher_interval(inspected, command[3], finish, replica):
            raise ValueError('The container started outside the completed launcher interval')
        processes, gap = inventory(sources, read_process)
        if gap:
            raise ValueError(gap.rstrip('.'))
        by_pid = {process.pid: process for process in processes}
        group_members = {}
        for process in processes:
            if key := container_identity(process.group):
                group_members.setdefault(key, []).append(process)
        members, reason = metadata_workload(sources, inspected, target.runtime, by_pid, group_members)
        if not members:
            raise ValueError(reason.rstrip('.'))
        init = by_pid[inspected.pid]
        if not metadata.start_matches(sources, init.start_ticks, inspected.started):
            raise ValueError('The container start time does not corroborate the current runtime PID')
        if target.runtime == 'Podman' and owner and metadata.launcher_owner(sources, init.pid) != owner:
            raise ValueError('The rootless Podman PID does not match the configured runtime owner')
        if gap := verify_members(members, sources, read_process, root_of):
            raise ValueError(gap.rstrip('.'))
        evidence = [f'The loaded Quadlet from {fields["SourcePath"]} declares Podman container {target.name}.']
        if target.runtime == 'Docker':
            labels = dict(inspected.labels)
            project = labels['com.docker.compose.project']
            service = labels['com.docker.compose.service']
            configuration = labels['com.docker.compose.project.config_files']
            evidence = [f'Docker Compose labels identify project {project}, service {service}, and {configuration}.',
                        'The project and paths match the loaded service definition.' if target.name else
                        f'The Compose labels match the loaded project directory {target.directory}.']
        evidence += [f'{target.runtime} reports {inspected.name} ({inspected.identifier}) with running PID {inspected.pid}.', reason,
                     'The container timing matches the launcher interval for this systemd invocation.',
                     'Configuration paths and names are references. File contents and the launcher’s runtime endpoint remain unverified.']
        if replica:
            evidence.insert(0, f'The requested full container ID matches one of {eligible} eligible running Compose containers.')
        selection = Selection(init, 'The loaded service configuration and local runtime evidence support this workload.',
                              target.runtime, len(members), tuple(evidence), (inspected,))
        return Snapshot(selection, fields['InvocationID'], tuple(fields.items()), command, True)
    except (OSError, ValueError, OverflowError, RecursionError) as error:
        reason = str(error) if type(error) is ValueError else 'Configured container verification could not be completed'
        return Snapshot(Selection(None, reason.rstrip('.')+'.'), recognized=recognized)
