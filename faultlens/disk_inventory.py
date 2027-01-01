"""Read whole disks and current mount dependencies without opening device nodes."""
from itertools import islice
import os
from pathlib import Path
import re

from . import raid_filesystems as graph
from .device_health import ATA, NVME, resolve_device
from .filesystems import mount_table
from .journal import BOOT_ID
from .processes import natural
from .raid_member_health import WWID, boot_identity, disk_identity, inode, read

MAX_DISKS = 64
MAX_ENTRIES = 2048
MAX_ARRAYS = 32
DISK = re.compile(r'(?:sd|vd|xvd|hd)[a-z]{1,5}|nvme[0-9]{1,5}n[0-9]{1,5}|(?:mmcblk|pmem|dasd)[0-9]{1,5}|dasd[a-z]{1,5}')
ARRAY = re.compile(r'md[0-9]{1,10}')
LIMITS = [
    'Current Linux whole disks and NVMe namespaces, including guest devices. Controller and guest disks can hide physical media.',
    'Only mounted filesystems visible in this namespace are mapped. Missing links do not establish an unused disk.',
    'A block dependency does not show actual I/O. RAID members can be spares or inactive.',
    'Health is read only on request for a verified direct ATA or PCIe NVMe disk.',
]


def optional(path, numeric=False):
    try:
        value = read(path, 128)
        if numeric:
            return natural(value)
        if value and value.isprintable():
            return value
    except graph.READ_ERRORS:
        pass
    return None


def describe(name, sys_root, boot):
    if not DISK.fullmatch(name):
        raise ValueError('Unexpected disk name')
    path = (sys_root / 'block' / name).resolve(strict=True)
    if path.name != name or (path / 'partition').is_file():
        raise ValueError('Unexpected whole disk')
    number = graph.verified_number(path, sys_root)
    identity = inode(path)
    wwid, sequence = disk_identity(path, sys_root)
    binding = None
    try:
        target = resolve_device(number, sys_root=sys_root)
        if (target.name != name or list(target.sysfs_identity) != identity
                or number != ':'.join(map(str, target.number))):
            raise ValueError('Disk changed')
        protocol = target.protocol
    except graph.READ_ERRORS:
        protocol = None
    if protocol and boot and (wwid or sequence):
        binding = {'name': name, 'device': number, 'boot_id': boot, 'inode': identity,
                   'protocol': protocol, 'wwid': wwid, 'diskseq': sequence}
    model = None
    try:
        device = (path / 'device').resolve(strict=True)
        if device.is_relative_to(sys_root / 'devices'):
            model = optional(device / 'model') or optional(device / 'name')
    except graph.READ_ERRORS:
        pass
    sectors = optional(path / 'size', numeric=True)
    size = sectors * 512 if sectors is not None and 0 < sectors < 2**55 else None
    return {'name': name, 'device': number, 'inode': identity, 'wwid': wwid, 'diskseq': sequence,
            'model': model, 'size_bytes': size, 'protocol': protocol, 'binding': binding}


def validate_binding(proof):
    if not isinstance(proof, dict) or set(proof) != {'name', 'device', 'boot_id', 'inode', 'protocol', 'wwid', 'diskseq'}:
        raise ValueError('Invalid disk reference')
    pattern = {'ata': ATA, 'nvme': NVME}.get(proof['protocol']) if isinstance(proof['protocol'], str) else None
    for key, regex in (('name', pattern), ('device', graph.DEVICE), ('boot_id', BOOT_ID)):
        if not regex or not isinstance(proof[key], str) or not regex.fullmatch(proof[key]):
            raise ValueError('Invalid disk identity')
    if proof['boot_id'] == '0' * 32 or not (proof['wwid'] or proof['diskseq']):
        raise ValueError('Missing disk identity')
    validate_identity(proof)
    return proof


def validate_identity(row):
    wwid, sequence, identity = row['wwid'], row['diskseq'], row['inode']
    if (not isinstance(identity, list) or len(identity) != 2
            or any(type(n) is not int or not 0 <= n < 2**64 for n in identity)
            or (sequence is not None and (type(sequence) is not int or not 0 < sequence < 2**64))
            or (wwid is not None and (not isinstance(wwid, str) or not WWID.fullmatch(wwid)
                                      or wwid.lower() in {'unknown', 'none'}))):
        raise ValueError('Invalid disk identity values')


def recheck(proof, *, sys_root=Path('/sys'), proc_root=Path('/proc')):
    validate_binding(proof)
    target = resolve_device(proof['device'], sys_root=sys_root)
    current = describe(proof['name'], sys_root, boot_identity(proc_root))
    if (current['binding'] != proof or list(target.sysfs_identity) != proof['inode']
            or target.protocol != proof['protocol'] or target.name != proof['name']):
        raise ValueError('Disk identity changed')
    return target


def dependencies(rows, arrays, before, read_mounts, sys_root, issues):
    targets = {row['device']: row for row in rows}
    cache = {}

    def capture(device):
        if device not in cache and len(cache) < graph.MAX_NODES:
            try:
                cache[device] = graph.read_block(device, sys_root, follow_raid=True)
            except graph.READ_ERRORS:
                cache[device] = None
        return cache.get(device)

    mounts = [mount for mount in before if graph.DEVICE.fullmatch(mount['device'])]
    if len(mounts) > graph.MAX_MOUNTS:
        issues.append('Additional mounts exceeded the block path limit.')
    if any(m['filesystem_type'] in {'btrfs', 'zfs'} for m in before):
        issues.append('Multi-device or anonymous filesystems can have unreported backing disks.')
    origins = [(m['device'], m) for m in mounts[:graph.MAX_MOUNTS]]
    for name in arrays:
        try:
            path = (sys_root / 'block' / name).resolve(strict=True)
            if path.name != name or not (path / 'md').is_dir():
                raise ValueError('Array changed')
            origins.append((graph.verified_number(path, sys_root), None))
        except graph.READ_ERRORS:
            issues.append('Some array identities could not be verified.')
    provisional = []
    for number, mount in origins:
        paths, complete = graph.trace(number, capture, targets)
        if not complete:
            issues.append('Some block dependencies were incomplete or exceeded the scan limits.')
        provisional.append((mount, paths))

    stable = {}
    for number, node in cache.items():
        try:
            if node and node == graph.read_block(number, sys_root, follow_raid=True):
                stable[number] = node
        except graph.READ_ERRORS:
            pass
    try:
        after = read_mounts()
    except graph.READ_ERRORS:
        after = []
        issues.append('Mounts could not be rechecked.')
    if before != after:
        issues.append('The mount inventory changed during collection.')
    visible = {m['mount_id']: m for m in after}
    old_targets, new_targets = graph.mount_devices(before), graph.mount_devices(after)
    remaining = graph.MAX_REPORT_LINKS
    for mount, paths in provisional:
        for number, path in paths.items():
            disk = targets[number]
            same = (all(stable.get(n.device) == n for n in path)
                    and list(path[-1].identity) == disk['inode'] and path[-1].name == disk['name'])
            if mount is None:
                disk['arrays'].append({'name': path[0].name, 'state': 'supported' if same else 'uncertain'})
                if not same:
                    issues.append('An array dependency changed during collection.')
                continue
            if not remaining or len(disk['filesystems']) >= graph.MAX_LINKS or len(mount['target']) > 512:
                issues.append('Additional mount links exceeded the display limits.')
                continue
            reason = None
            if not same:
                reason = 'The block path changed or could not be verified.'
            elif visible.get(mount['mount_id']) != mount:
                reason = 'The mount changed or could not be rechecked.'
            elif old_targets[mount['target']] != {mount['device']} or new_targets[mount['target']] != {mount['device']}:
                reason = 'Several devices shared the mount target.'
            elif any(child.device in parent.uncertain_members for parent, child in zip(path, path[1:])):
                reason = 'Active in-sync RAID membership is unverified. The disk may be spare, rebuilding or inactive.'
            elif mount['filesystem_type'] in {'btrfs', 'zfs'}:
                reason = 'A multi-device filesystem needs additional mapping evidence.'
            if reason:
                issues.append('Some filesystem links remain uncertain.')
            disk['filesystems'].append({'mount_id': mount['mount_id'], 'target': mount['target'],
                'filesystem_type': mount['filesystem_type'], 'device': mount['device'],
                'state': 'uncertain' if reason else 'supported', 'reason': reason,
                'path': [{'name': n.name, 'device': n.device, 'kind': n.kind} for n in path]})
            remaining -= 1


def collect(*, sys_root=Path('/sys'), proc_root=Path('/proc'), read_mounts=mount_table):
    issues = []
    boot = boot_identity(proc_root)
    with os.scandir(sys_root / 'block') as entries:
        names = [entry.name for entry in islice(entries, MAX_ENTRIES + 1)]
    if len(names) > MAX_ENTRIES:
        issues.append('The block inventory reached its scan limit.')
    names = sorted(names[:MAX_ENTRIES])
    disks = [name for name in names if DISK.fullmatch(name)]
    arrays = [name for name in names if ARRAY.fullmatch(name)]
    if len(disks) > MAX_DISKS or len(arrays) > MAX_ARRAYS:
        issues.append('The block inventory reached its scan limit.')
    rows, seen = [], set()
    for name in disks[:MAX_DISKS]:
        try:
            row = describe(name, sys_root, boot)
            if row['device'] in seen:
                raise ValueError('Conflicting device number')
            seen.add(row['device'])
            rows.append(dict(row, filesystems=[], arrays=[]))
        except graph.READ_ERRORS:
            issues.append('Some disks were inaccessible or changed during enumeration.')
    if rows:
        try:
            before = read_mounts()
        except graph.READ_ERRORS:
            before = []
            issues.append('The mount inventory could not be read.')
        dependencies(rows, arrays[:MAX_ARRAYS], before, read_mounts, sys_root, issues)
    for row in rows:
        try:
            current = describe(row['name'], sys_root, boot)
            unchanged = all(row[key] == value for key, value in current.items())
        except graph.READ_ERRORS:
            unchanged = False
        row['state'] = 'observed' if unchanged else 'uncertain'
        if not unchanged:
            issues.append('A disk changed or disappeared. Refresh Storage before using its identity.')
            row.update(binding=None, arrays=[], filesystems=[])
        row['health'] = ('not_checked' if row['binding'] else 'uncertain' if row['protocol'] or not unchanged
                         else 'unsupported')
    issues = list(dict.fromkeys(issues))
    return {'schema_version': 1, 'command': 'disks', 'state': 'partial' if issues else 'available',
            'rows': rows, 'coverage': {'issues': issues}, 'limitations': LIMITS}


def validate(data):
    """Reject invalid bindings or dependency paths before exposing a health action."""
    issues = data['coverage']['issues']
    if (not isinstance(issues, list) or len(issues) > 16 or data['limitations'] != LIMITS
            or any(not isinstance(issue, str) or len(issue) > 256 for issue in issues)
            or data['state'] != ('partial' if issues else 'available') or len(data['rows']) > MAX_DISKS):
        raise ValueError('Invalid disk coverage')
    names, numbers = set(), set()
    remaining = graph.MAX_REPORT_LINKS
    for row in data['rows']:
        name, number = row['name'], row['device']
        if (not DISK.fullmatch(name) or not graph.DEVICE.fullmatch(number) or name in names or number in numbers
                or row['state'] not in {'observed', 'uncertain'} or row['protocol'] not in {None, 'ata', 'nvme'}
                or (row['model'] is not None and (not isinstance(row['model'], str) or len(row['model']) > 128))
                or (row['size_bytes'] is not None and (type(row['size_bytes']) is not int
                                                       or not 0 < row['size_bytes'] < 2**64))):
            raise ValueError('Invalid whole disk')
        names.add(name)
        numbers.add(number)
        validate_identity(row)
        if row['binding'] is not None:
            proof = validate_binding(row['binding'])
            if any(row[key] != value for key, value in proof.items() if key != 'boot_id'):
                raise ValueError('Conflicting disk reference')
        if row['state'] == 'uncertain' and (row['binding'] or row['arrays'] or row['filesystems']):
            raise ValueError('Unverified disk links')
        health = ('not_checked' if row['binding'] else 'uncertain' if row['protocol'] or row['state'] == 'uncertain'
                  else 'unsupported')
        if row['health'] != health:
            raise ValueError('Unexpected disk health result')
        if (not isinstance(row['arrays'], list) or len(row['arrays']) > MAX_ARRAYS
                or not isinstance(row['filesystems'], list) or len(row['filesystems']) > min(remaining, graph.MAX_LINKS)):
            raise ValueError('Invalid disk associations')
        remaining -= len(row['filesystems'])
        for array in row['arrays']:
            if not ARRAY.fullmatch(array['name']) or array['state'] not in {'supported', 'uncertain'}:
                raise ValueError('Invalid array reference')
        ids = set()
        for link in row['filesystems']:
            path, reason = link['path'], link['reason']
            if (not isinstance(path, list) or not 1 <= len(path) <= graph.MAX_DEPTH
                    or type(link['mount_id']) is not int or not 0 < link['mount_id'] < 2**64 or link['mount_id'] in ids
                    or not isinstance(link['target'], str) or not link['target'].startswith('/') or len(link['target']) > 512
                    or not graph.FILESYSTEM.fullmatch(link['filesystem_type'])
                    or link['state'] != ('supported' if reason is None else 'uncertain')
                    or (reason is not None and (not isinstance(reason, str) or not 0 < len(reason) <= 256))):
                raise ValueError('Invalid disk filesystem evidence')
            ids.add(link['mount_id'])
            seen = set()
            for node in path:
                if (not graph.DEVICE.fullmatch(node['device']) or node['device'] in seen
                        or not graph.NAME.fullmatch(node['name']) or node['kind'] not in graph.KINDS):
                    raise ValueError('Invalid disk path')
                seen.add(node['device'])
            if (path[0]['device'] != link['device'] or path[-1]['device'] != number
                    or path[-1]['name'] != name or path[-1]['kind'] != 'block'):
                raise ValueError('Invalid disk path endpoints')
    return data
