"""Resolve current mount-to-md paths using bounded kernel block dependencies."""
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from itertools import islice
import os
from pathlib import Path
import re

from .raid_member_health import inode, read

DEVICE = re.compile(r'[1-9][0-9]{0,9}:[0-9]{1,10}')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.!+:-]{0,63}')
FILESYSTEM = re.compile(r'[A-Za-z0-9._-]{1,64}')
KINDS = {'raid', 'partition', 'lvm', 'crypt', 'mapper', 'block'}
MAX_NODES = 256
MAX_DEPTH = 10
MAX_SLAVES = 32
MAX_MOUNTS = 256
MAX_LINKS = 16
MAX_REPORT_LINKS = 64
READ_ERRORS = (OSError, ValueError, RuntimeError)
SCOPE = ('Mounted filesystems in the current namespace only. A dependency shows where I/O can travel. '
         'Filesystem availability, integrity and historical impact remain unverified.')


@dataclass(frozen=True)
class Block:
    device: str
    name: str
    kind: str
    location: Path
    identity: tuple
    md_identity: tuple | None
    dependencies: tuple
    complete: bool
    uncertain_members: tuple = ()


def verified_number(path, sys_root):
    if not path.is_relative_to(sys_root / 'devices') or not NAME.fullmatch(path.name):
        raise ValueError('Unexpected block path')
    device = read(path / 'dev')
    if not DEVICE.fullmatch(device) or (sys_root / 'dev/block' / device).resolve(strict=True) != path:
        raise ValueError('Block identity does not agree with sysfs')
    return device


def active_member(array, child):
    """A listed slave can also be a spare or a failed disk."""
    from .raid_status import ACTIVE, member_flags

    member = array / 'md' / ('dev-' + child.name)
    try:
        flags = member_flags(read(member / 'state'))
        return (read(array / 'md/array_state') in ACTIVE and 'in_sync' in flags
                and not set(flags).intersection({'faulty', 'blocked', 'spare', 'replacement'})
                and (member / 'block').resolve(strict=True) == child)
    except READ_ERRORS:
        return False


def read_block(device, sys_root, *, follow_raid=False):
    path = (sys_root / 'dev/block' / device).resolve(strict=True)
    if verified_number(path, sys_root) != device:
        raise ValueError('Block device changed')
    identity = tuple(inode(path))
    md = tuple(inode(path / 'md')) if (path / 'md').is_dir() else None
    if md and not follow_raid:
        return Block(device, path.name, 'raid', path, identity, md, (), True)
    if (path / 'partition').is_file():
        parent = verified_number(path.parent, sys_root)
        return Block(device, path.name, 'partition', path, identity, None, (parent,), True)
    kind, name = 'raid' if md else 'block', path.name
    if re.fullmatch(r'dm-[0-9]{1,10}', path.name):
        kind = 'mapper'
        try:
            uuid = read(path / 'dm/uuid')
            if uuid.startswith('LVM-'):
                kind = 'lvm'
            elif uuid.startswith('CRYPT-'):
                kind = 'crypt'
            label = read(path / 'dm/name')
            if NAME.fullmatch(label):
                name = label
        except READ_ERRORS:
            pass
    dependencies = set()
    uncertain = set()
    complete = True
    try:
        with os.scandir(path / 'slaves') as entries:
            for index, entry in enumerate(islice(entries, MAX_SLAVES + 1)):
                if index == MAX_SLAVES:
                    complete = False
                    break
                try:
                    if not entry.is_symlink():
                        raise ValueError('Unexpected slave entry')
                    child = (path / 'slaves' / entry.name).resolve(strict=True)
                    number = verified_number(child, sys_root)
                    dependencies.add(number)
                    if md and not active_member(path, child):
                        uncertain.add(number)
                except READ_ERRORS:
                    complete = False
    except READ_ERRORS:
        complete = False
    if kind in {'mapper', 'crypt', 'lvm', 'raid'} and not dependencies:
        complete = False
    return Block(device, name, kind, path, identity, md, tuple(sorted(dependencies)), complete,
                 tuple(sorted(uncertain)))


def trace(source, lookup, targets):
    """Keep a single shortest path per target and bound even cyclic input."""
    queue = deque([(source, ())])
    visited = set()
    matched = {}
    complete = True
    while queue:
        device, route = queue.popleft()
        if device in {step.device for step in route}:
            complete = False
            continue
        if device in visited:
            continue
        visited.add(device)
        node = lookup(device)
        if node is None:
            complete = False
            continue
        path = (*route, node)
        if device in targets:
            matched[device] = path
            continue
        complete &= node.complete
        if len(path) >= MAX_DEPTH:
            complete &= not node.dependencies
            continue
        queue.extend((child, path) for child in node.dependencies)
    return matched, complete


def mount_devices(mounts):
    indexed = defaultdict(set)
    for mount in mounts:
        indexed[mount['target']].add(mount['device'])
    return indexed


def collect(arrays, mounts, sys_root):
    if not mounts:
        return
    counts = Counter(row['device'] for row in arrays if row['device'])
    targets = {}
    for row in arrays:
        if counts[row['device']] > 1:
            row['filesystem_impact'] = impact([], ['Multiple RAID names reported the same block device number.'])
        elif row['device']:
            targets[row['device']] = row
    if not targets:
        return
    cached = {}

    def capture(device):
        if device not in cached and len(cached) < MAX_NODES:
            try:
                cached[device] = read_block(device, sys_root)
            except READ_ERRORS:
                cached[device] = None
        return cached.get(device)

    scans = []
    eligible = [mount for mount in mounts if 'mount_id' in mount]
    devices_by_target = mount_devices(eligible)
    block_mounts = sorted((mount for mount in eligible if DEVICE.fullmatch(mount['device'])),
                          key=lambda mount: mount['device'] not in targets)
    unresolved = sum(not DEVICE.fullmatch(mount['device']) and mount['filesystem_type'] in {'btrfs', 'zfs'}
                     for mount in eligible)
    for mount in block_mounts[:MAX_MOUNTS]:
        found, complete = trace(mount['device'], capture, targets)
        scans.append((mount, found, complete))
    if not scans and not unresolved:
        return

    stable = {}
    for device, earlier in cached.items():
        if earlier is None:
            continue
        try:
            if earlier != read_block(device, sys_root):
                continue
        except READ_ERRORS:
            continue
        if device in targets:
            array = targets[device]
            identity = array.get('kernel_identity')
            if (not identity or earlier.kind != 'raid' or earlier.name != array['name']
                    or (*earlier.identity, *earlier.md_identity) != tuple(identity)):
                continue
        stable[device] = earlier

    results = {device: [] for device in targets}
    for mount, candidates, complete in scans:
        verified, rechecked = trace(mount['device'], stable.get, targets)
        unresolved += (not complete or not rechecked or mount['filesystem_type'] in {'btrfs', 'zfs'})
        for device, provisional in candidates.items():
            path = verified.get(device)
            hidden = len(devices_by_target[mount['target']]) > 1
            reason = ('Multiple devices share this mount target. The visible mount is unresolved.' if hidden else
                      'The mount device and its block dependency path were stable across both reads.' if path else
                      'The block path or array identity could not be verified across both reads.')
            results[device].append({'mount_id': mount['mount_id'], 'target': mount['target'],
                'filesystem_type': mount['filesystem_type'], 'device': mount['device'],
                'state': 'supported' if path and not hidden else 'uncertain',
                'path': [{'device': node.device, 'name': node.name, 'kind': node.kind} for node in path or provisional],
                'reason': reason})
    issues = []
    if unresolved:
        issues.append(f'{unresolved} mount rows had incomplete block dependencies or anonymous filesystem device IDs.')
    if len(block_mounts) > MAX_MOUNTS:
        issues.append('Some mounts were outside the block dependency scan limit.')
    remaining = MAX_REPORT_LINKS
    for device, array in sorted(targets.items(), key=lambda item: item[1]['assessment'] == 'active'):
        links = results[device]
        links.sort(key=lambda row: (row['state'] != 'supported', row['target'], row['mount_id']))
        notes = list(issues)
        if any(row['state'] == 'uncertain' for row in links):
            notes.append('Some mount dependencies changed or could not be rechecked.')
        limit = min(MAX_LINKS, remaining)
        if len(links) > limit:
            notes.append('Additional matching mount rows were omitted.')
        retained = links[:limit]
        array['filesystem_impact'] = impact(retained, notes)
        remaining -= len(retained)


def impact(links, issues):
    supported = any(row['state'] == 'supported' for row in links)
    return {'state': ('partial' if issues else 'supported') if supported else 'unknown',
            'filesystems': links, 'issues': issues, 'scope': SCOPE}


def recheck_mounts(raid, before, after):
    """A disappearing, replaced or moved mount is only a provisional match."""
    expected = {row['mount_id']: row for row in before if DEVICE.fullmatch(row['device'])}
    current = {row['mount_id']: row for row in after or () if DEVICE.fullmatch(row['device'])}
    previous_devices, current_devices = mount_devices(before), mount_devices(after or ())
    for array in raid['arrays']:
        if 'filesystem_impact' not in array:
            continue
        result = array['filesystem_impact']
        changed = False
        for row in result['filesystems']:
            if (current.get(row['mount_id']) != expected.get(row['mount_id'])
                    or current_devices[row['target']] != previous_devices[row['target']]):
                row.update(state='uncertain', reason='The mount changed or its identity could not be rechecked.')
                changed = True
        if changed or after is None or expected != current:
            notes = result['issues'] + ['The mount inventory changed or could not be rechecked.']
            array['filesystem_impact'] = impact(result['filesystems'], notes)


def validate(result, array):
    if (not isinstance(result, dict) or result.get('scope') != SCOPE
            or not isinstance(result.get('issues'), list) or len(result['issues']) > 5
            or any(not isinstance(issue, str) or len(issue) > 256 for issue in result['issues'])
            or not isinstance(result.get('filesystems'), list) or len(result['filesystems']) > MAX_LINKS):
        raise ValueError('Invalid RAID filesystem impact')
    mounts = set()
    for row in result['filesystems']:
        path = row['path']
        if (type(row['mount_id']) is not int or not 0 < row['mount_id'] < 2**64 or row['mount_id'] in mounts
                or not isinstance(row['target'], str) or not row['target'].startswith('/') or len(row['target']) > 4096
                or not FILESYSTEM.fullmatch(row['filesystem_type']) or row['state'] not in {'supported', 'uncertain'}
                or not isinstance(row['reason'], str) or not 0 < len(row['reason']) <= 256
                or not isinstance(path, list) or not 0 < len(path) <= MAX_DEPTH):
            raise ValueError('Invalid RAID filesystem link')
        mounts.add(row['mount_id'])
        seen = set()
        for node in path:
            if (not DEVICE.fullmatch(node['device']) or not NAME.fullmatch(node['name'])
                    or node['kind'] not in KINDS or node['device'] in seen):
                raise ValueError('Invalid RAID block dependency path')
            seen.add(node['device'])
        if path[0]['device'] != row['device'] or path[-1]['device'] != array['device']:
            raise ValueError('Invalid RAID block dependency endpoints')
        if row['state'] == 'supported' and (path[-1]['kind'], path[-1]['name']) != ('raid', array['name']):
            raise ValueError('Invalid RAID block dependency identity')
    if result != impact(result['filesystems'], result['issues']):
        raise ValueError('Inconsistent RAID filesystem impact')
