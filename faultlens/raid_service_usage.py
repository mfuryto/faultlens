"""Bounded, metadata-only observation of services using RAID-backed mounts."""
from collections import defaultdict
from contextlib import ExitStack
from datetime import datetime, timezone
from itertools import islice
import os
import re
import stat

from .commands import validate_service_unit
from .filesystems import mounts
from .processes import DIRECTORY, natural, process_relationship, read_at
from .raid_filesystems import DEVICE, FILESYSTEM
from .recorded_cgroups import system_unit

MAX_PROCESSES = 256
MAX_PROC_ENTRIES = 32768
MAX_FDS = 64
MAX_TOTAL_FDS = 2048
MAX_PRIVATE_PROCESSES = 16
MAX_TARGETS = 64
MAX_MATCHES = 128
MAX_SERVICES = 24
READ_ERRORS = (OSError, ValueError)
NAMESPACE = re.compile(r'mnt:\[[1-9][0-9]{0,19}\]')
SCOPE = ('A bounded sample of open files and directories held by processes in visible systemd service cgroups. '
         'This shows potential impact at collection time. Service availability and past or unobserved accesses remain unknown.')


def selectors(values):
    if not isinstance(values, list) or not 0 < len(values) <= MAX_TARGETS:
        raise ValueError('Invalid RAID service mount selection')
    result = {}
    for entry in values:
        if (not isinstance(entry, list) or len(entry) != 2 or type(entry[0]) is not int
                or not 0 < entry[0] < 2**64 or entry[0] in result
                or not isinstance(entry[1], str) or not DEVICE.fullmatch(entry[1])):
            raise ValueError('Invalid RAID service mount selector')
        result[entry[0]] = entry[1]
    return result


def mount_key(row):
    return {key: row[key] for key in ('mount_id', 'device', 'target', 'filesystem_type')}


def namespace(directory):
    name = os.readlink('ns/mnt', dir_fd=directory)
    if not NAMESPACE.fullmatch(name):
        raise ValueError('Unverified mount namespace')
    return name


def service_group(text):
    paths = set()
    for line in text.splitlines():
        hierarchy, controllers, path = line.split(':', 2)
        if (hierarchy == '0' and not controllers) or 'name=systemd' in controllers.split(','):
            paths.add(path)
    if len(paths) > 1:
        raise ValueError('Conflicting systemd cgroup paths')
    if len(paths) != 1:
        return None
    group = paths.pop()
    unit = system_unit(group)
    return (validate_service_unit(unit), group) if unit else None


def identity(process, pid):
    start = process_relationship(read_at(process, 'stat', 4096), pid)[1]
    group = service_group(read_at(process, 'cgroup', 4096))
    return (start, group)


def fd_identity(text):
    found = {}
    for line in text.splitlines():
        name, separator, value = line.partition(':')
        if name in {'mnt_id', 'ino'}:
            if not separator or name in found:
                raise ValueError('Invalid descriptor identity')
            found[name] = natural(value.strip())
    if found.keys() != {'mnt_id', 'ino'} or not found['mnt_id'] or not found['ino']:
        raise ValueError('Descriptor identity unavailable')
    return found['mnt_id'], found['ino']


def matches(process, process_ns, host_ns, host, by_device, budget):
    if process_ns == host_ns:
        candidates = {identity: (row['device'], [identity]) for identity, row in host.items()}
        style = 'mount_id'
    else:
        table = mounts(read_at(process, 'mountinfo', 1048576))
        candidates = {row['mount_id']: (row['device'], by_device[row['device'], row['filesystem_type']])
                      for row in table if (row['device'], row['filesystem_type']) in by_device}
        style = 'namespace_device'
    if not candidates:
        return set(), budget, False
    observed = set()
    incomplete = False
    with ExitStack() as stack:
        fds = os.open('fd', DIRECTORY, dir_fd=process)
        stack.callback(os.close, fds)
        info = os.open('fdinfo', DIRECTORY, dir_fd=process)
        stack.callback(os.close, info)
        entries = stack.enter_context(os.scandir(info))
        limit = min(MAX_FDS, budget)
        for n, entry in enumerate(islice(entries, limit + 1)):
            if n == limit:
                incomplete = True
                break
            budget -= 1
            if not re.fullmatch(r'[0-9]{1,10}', entry.name):
                incomplete = True
                continue
            try:
                mount_id, ino = fd_identity(read_at(info, entry.name, 4096))
                if mount_id not in candidates:
                    continue
                device, identities = candidates[mount_id]
                file = os.stat(entry.name, dir_fd=fds)
                if not (stat.S_ISREG(file.st_mode) or stat.S_ISDIR(file.st_mode)):
                    continue
                if (file.st_ino != ino or f'{os.major(file.st_dev)}:{os.minor(file.st_dev)}' != device
                        or fd_identity(read_at(info, entry.name, 4096)) != (mount_id, ino)):
                    incomplete = True
                    continue
                observed.update((item, style) for item in identities)
            except READ_ERRORS:
                incomplete = True
    if style == 'namespace_device' and observed:
        reread = {row['mount_id']: (row['device'], row['filesystem_type'])
                  for row in mounts(read_at(process, 'mountinfo', 1048576))}
        if reread != {row['mount_id']: (row['device'], row['filesystem_type']) for row in table}:
            return set(), budget, True
    return observed, budget, incomplete


def scan(directory, host_ns, host):
    by_device = defaultdict(list)
    for row in host.values():
        by_device[row['device'], row['filesystem_type']].append(row['mount_id'])
    hits = {}
    issues = set()
    budget = MAX_TOTAL_FDS
    private = 0
    with os.scandir(directory) as entries:
        retained = list(islice(entries, MAX_PROC_ENTRIES + 1))
    pids = sorted(int(item.name) for item in retained if re.fullmatch(r'[1-9][0-9]{0,9}', item.name)
                  and int(item.name) < 2**31)
    if len(retained) > MAX_PROC_ENTRIES or len(pids) > MAX_PROCESSES:
        issues.add('Process enumeration reached its limit.')
    for pid in pids[:MAX_PROCESSES]:
        if budget <= 0:
            issues.add('The descriptor sample reached its total limit.')
            break
        process = None
        try:
            process = os.open(str(pid), DIRECTORY, dir_fd=directory)
            before = identity(process, pid)
            if not before[1]:
                continue
            unit = before[1][0]
            mount_ns = namespace(process)
            if mount_ns != host_ns:
                if private >= MAX_PRIVATE_PROCESSES:
                    issues.add('Additional processes in private mount namespaces were outside the scan limit.')
                    continue
                private += 1
            previous_budget = budget
            try:
                observed, budget, partial = matches(process, mount_ns, host_ns, host, by_device, budget)
            except READ_ERRORS:
                budget = max(0, previous_budget - MAX_FDS)
                raise
            if partial:
                issues.add('Some descriptors were unreadable, changed, or outside the per-process limit.')
            if identity(process, pid) != before or namespace(process) != mount_ns:
                issues.add('Process identity, service cgroup or mount namespace changed during collection.')
                continue
            for mount_id, style in sorted(observed):
                key = unit, mount_id
                if key not in hits or hits[key]['evidence'] == 'namespace_device' and style == 'mount_id':
                    hits[key] = {'unit': unit, 'mount_id': mount_id, 'pid': pid, 'evidence': style}
        except READ_ERRORS:
            issues.add('Some process, cgroup, namespace or descriptor data could not be read.')
        finally:
            if process is not None:
                os.close(process)
    if len(hits) > MAX_MATCHES:
        issues.add('Additional observed service and mount associations were omitted.')
    return list(hits.values())[:MAX_MATCHES], issues


def collect(values, *, proc_root='/proc'):
    selected = selectors(values)
    with ExitStack() as stack:
        directory = os.open(proc_root, DIRECTORY)
        stack.callback(os.close, directory)
        own = os.open('self', DIRECTORY & ~os.O_NOFOLLOW, dir_fd=directory)
        stack.callback(os.close, own)
        host_ns = namespace(own)

        def snapshot():
            return {row['mount_id']: mount_key(row) for row in mounts(read_at(own, 'mountinfo', 1048576))
                    if selected.get(row['mount_id']) == row['device']}

        before = snapshot()
        observed, issues = scan(directory, host_ns, before) if before else ([], set())
        after = snapshot()
        stable = {key: value for key, value in before.items() if after.get(key) == value}
        namespace_changed = namespace(own) != host_ns
        if len(stable) != len(selected) or namespace_changed:
            issues.add('Some selected mount identities could not be rechecked.')
        if namespace_changed:
            stable = {}
    return {'mounts': list(stable.values()), 'matches': [row for row in observed if row['mount_id'] in stable],
            'issues': sorted(issues)}


def validate(report, requested):
    if (not isinstance(report, dict) or set(report) != {'mounts', 'matches', 'issues'}
            or not all(isinstance(report[key], list) for key in ('mounts', 'matches', 'issues'))
            or len(report['mounts']) > MAX_TARGETS or len(report['matches']) > MAX_MATCHES
            or len(report['issues']) > 8 or any(not isinstance(row, str) or len(row) > 256 for row in report['issues'])):
        raise ValueError('Invalid service mount evidence')
    mounts_by_id = {}
    for row in report['mounts']:
        key = row['mount_id']
        if (type(key) is not int or key not in requested or key in mounts_by_id
                or row['device'] != requested[key] or not FILESYSTEM.fullmatch(row['filesystem_type'])
                or not isinstance(row['target'], str) or not row['target'].startswith('/') or len(row['target']) > 4096):
            raise ValueError('Invalid rechecked service mount')
        mounts_by_id[key] = mount_key(row)
    seen = set()
    for row in report['matches']:
        validate_service_unit(row['unit'])
        if (type(row['mount_id']) is not int or row['mount_id'] not in mounts_by_id
                or type(row['pid']) is not int or not 0 < row['pid'] < 2**31
                or row['evidence'] not in {'mount_id', 'namespace_device'}):
            raise ValueError('Invalid service descriptor association')
        key = row['unit'], row['mount_id']
        if key in seen:
            raise ValueError('Duplicate service descriptor association')
        seen.add(key)
    return mounts_by_id


def correlate(array, report, mounts_by_id):
    links = {row['mount_id']: row for row in array['filesystem_impact']['filesystems']}
    grouped = defaultdict(list)
    issues = list(report['issues'])
    if any(mounts_by_id.get(key) != mount_key(row) for key, row in links.items()):
        issues.append('Some mounts no longer matched the Storage snapshot.')
    for row in report['matches']:
        link = links.get(row['mount_id'])
        if not link or mounts_by_id[row['mount_id']] != mount_key(link):
            continue
        supported = row['evidence'] == 'mount_id' and link['state'] == 'supported'
        grouped[row['unit']].append({**row, 'target': link['target'], 'state': 'supported' if supported else 'uncertain',
                                    'filesystem_link': link['state']})
    services = [{'unit': unit, 'state': 'supported' if any(row['state'] == 'supported' for row in rows) else 'uncertain',
                 'mounts': rows} for unit, rows in sorted(grouped.items())]
    services.sort(key=lambda row: row['state'] != 'supported')
    if len(services) > MAX_SERVICES:
        issues.append('Additional services were omitted.')
    return {'state': 'partial' if issues else 'available', 'services': services[:MAX_SERVICES],
            'issues': issues, 'scope': SCOPE}


def attach(arrays, runner):
    """Keep a timeout or malformed process sample independent of the RAID inventory."""
    import json

    from .journal import bounded_structure, reject_constant, unique_object

    unsampled = 'No mounted filesystem was linked to this array for the service lookup.'
    targets = {}
    for array in arrays:
        array['service_impact'] = {'state': 'unavailable', 'services': [], 'issues': [unsampled], 'scope': SCOPE}
        for link in array.get('filesystem_impact', {}).get('filesystems', []):
            targets[link['mount_id']] = link['device']
    if not targets:
        return
    reader = getattr(runner, 'read_raid_service_usage', None)
    try:
        result = reader([list(item) for item in sorted(targets.items())]) if reader else None
        if (result is None or result.state != 'completed' or result.returncode != 0
                or len(result.stdout.encode()) > 524288):
            raise ValueError('Service file metadata unavailable')
        report = json.loads(result.stdout, object_pairs_hook=unique_object, parse_constant=reject_constant)
        bounded_structure(report)
        verified = validate(report, targets)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        for array in arrays:
            if array.get('filesystem_impact', {}).get('filesystems'):
                array['service_impact']['issues'] = ['The separate service file metadata scan was unavailable or invalid.']
        return
    sampled_at = datetime.now(timezone.utc).isoformat()
    for array in arrays:
        if array.get('filesystem_impact', {}).get('filesystems'):
            array['service_impact'] = {**correlate(array, report, verified), 'collected_at': sampled_at}
