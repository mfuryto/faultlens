"""Bounded, read-only Linux md inventory for the current storage snapshot."""
from contextlib import contextmanager
from itertools import islice
import os
from pathlib import Path
import re

from .processes import DIRECTORY, natural, read_at
from .raid_progress import OPERATIONS, describe as sync_status, kernel_limit
from .raid_redundancy import evaluate as redundancy

MAX_ARRAYS = 16
MAX_MEMBERS = 128
MAX_BLOCK_ENTRIES = 2048
NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.!+:-]{0,63}')
TOKEN = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}')
NUMBER = re.compile(r'[0-9]{1,10}:[0-9]{1,10}')
ACTIVE = {'active', 'active-idle', 'clean', 'write-pending', 'readonly', 'read-auto'}
INACTIVE = {'clear', 'inactive', 'suspended'}
ACTIONS = {'idle', 'recover', 'recovery', 'resync', 'reshape', 'check', 'repair', 'frozen', 'delayed'}
READ_ERRORS = (OSError, ValueError)


@contextmanager
def directory(path):
    descriptor = os.open(path, DIRECTORY)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def attribute(descriptor, key, parse):
    try:
        return parse(read_at(descriptor, key, 256).strip())
    except READ_ERRORS:
        return None


def match(value, pattern):
    if pattern.fullmatch(value) is None:
        raise ValueError('Invalid md field')
    return value


def member_flags(value):
    flags = value.split(',')
    if len(flags) > 16 or len(set(flags)) != len(flags):
        raise ValueError('Invalid md member state')
    return [match(flag, TOKEN) for flag in flags]


def progress(value):
    completed, total = (natural(part.strip()) for part in value.split('/'))
    if not 0 < total or completed > total:
        raise ValueError('Invalid md progress')
    return {'completed_sectors': completed, 'total_sectors': total,
            'percent': round(100 * completed / total, 2)}


def members(md):
    rows = []
    complete = True
    with os.scandir(md) as entries:
        for n, entry in enumerate(islice(entries, MAX_BLOCK_ENTRIES + 1)):
            if n == MAX_BLOCK_ENTRIES:
                complete = False
                break
            if not entry.name.startswith('dev-'):
                continue
            name = entry.name[4:]
            if len(rows) >= MAX_MEMBERS or not NAME.fullmatch(name):
                complete = False
                break
            try:
                child = os.open(entry.name, DIRECTORY, dir_fd=md)
                try:
                    flags = attribute(child, 'state', member_flags)
                    reported_slot = attribute(child, 'slot', lambda value: 'none' if value == 'none' else natural(value))
                finally:
                    os.close(child)
            except OSError:
                flags, reported_slot = None, None
            rows.append({'name': name, 'slot': None if reported_slot == 'none' else reported_slot,
                         'slot_known': reported_slot is not None, 'flags': flags})
    return sorted(rows, key=lambda row: row['name']), complete


def checkpoint(value):
    if value == 'none':
        return False
    natural(value)
    return True


def topology(md):
    rows, complete = members(md)
    return {'level': attribute(md, 'level', lambda value: match(value, TOKEN)),
            'layout': attribute(md, 'layout', natural),
            'reshaping': attribute(md, 'reshape_position', checkpoint),
            'resync_pending': attribute(md, 'resync_start', checkpoint),
            'array_state': attribute(md, 'array_state', lambda value: match(value, TOKEN)),
            'expected_members': attribute(md, 'raid_disks', natural),
            'degraded_members': attribute(md, 'degraded', natural),
            'action': attribute(md, 'sync_action', lambda value: match(value, TOKEN)),
            'members': rows, 'members_complete': complete}


def read_sync(md, action):
    if action not in OPERATIONS:
        advancing = action in ACTIONS - {'idle', 'frozen', 'delayed'}
        return (attribute(md, 'sync_completed', progress) if advancing else None,
                sync_status(action, None, None, None) if action in {'frozen', 'delayed'} else None)
    limit = attribute(md, 'sync_max', kernel_limit)
    before = attribute(md, 'sync_completed', lambda value: value if value == 'delayed' else progress(value))
    speed = attribute(md, 'sync_speed', natural)
    after = attribute(md, 'sync_completed', lambda value: value if value == 'delayed' else progress(value))
    if before == after == 'delayed':
        return None, sync_status(action, None, None, limit, delayed=True)
    if (not isinstance(before, dict) or not isinstance(after, dict)
            or after['total_sectors'] != before['total_sectors']
            or after['completed_sectors'] < before['completed_sectors']
            or limit != attribute(md, 'sync_max', kernel_limit)):
        return None, sync_status(action, None, None, None)
    return after, sync_status(action, after, speed, limit)


def consistency(md, action, level):
    if level in {'linear', 'raid0'}:
        return {'state': 'not_applicable', 'mismatch_sectors': None, 'policy': None, 'last_action': None}
    policy = attribute(md, 'consistency_policy', lambda text: match(text, TOKEN))
    previous = attribute(md, 'last_sync_action', lambda text: match(text, TOKEN))
    first = attribute(md, 'mismatch_cnt', natural)
    last = attribute(md, 'mismatch_cnt', natural)
    count = first if first == last else None
    state = ('mismatch' if count else 'in_progress' if action in {'check', 'repair', 'resync'}
             else 'unknown' if count is None else 'zero_reported')
    return {'state': state, 'mismatch_sectors': count, 'policy': policy, 'last_action': previous}


def read_array(name, sys_root, boot=None):
    row = {'name': name, 'device': None, 'level': None, 'array_state': None, 'expected_members': None,
           'degraded_members': None, 'action': None, 'members': [], 'members_complete': False,
           'missing_slots': None, 'progress': None, 'sync': None, 'kernel_identity': None,
           'assessment': 'unknown', 'issues': [], 'mounts': [],
           'layout': None, 'reshaping': None, 'resync_pending': None}
    try:
        link = sys_root / 'block' / name
        device = link.resolve(strict=True)
        if not device.is_relative_to(sys_root / 'devices') or device.name != name:
            raise ValueError('Unexpected md sysfs path')
        with directory(device) as block, directory(device / 'md') as md:
            before = os.fstat(block)
            md_before = os.fstat(md)
            row['device'] = attribute(block, 'dev', lambda value: match(value, NUMBER))
            snapshot = topology(md)
            from .raid_member_health import identify

            links = {}
            if boot:
                for member in snapshot['members']:
                    try:
                        links[member['name']], _ = identify(name, member['name'], boot, sys_root=sys_root)
                    except READ_ERRORS:
                        pass
            operation = snapshot['action']
            measured, sync = read_sync(md, operation)
            check = consistency(md, operation, snapshot['level'])
            stable = (topology(md) == snapshot and os.path.samestat(link.stat(), before)
                      and os.path.samestat((device / 'md').stat(), md_before))
        row.update(snapshot)
    except READ_ERRORS:
        row['issues'].append('Array attributes unavailable.')
        return row
    if not stable:
        row['issues'].append('Array state or membership changed while reading.')
        return row
    for member in row['members']:
        member['disk_link'] = links.get(member['name'])
    row['kernel_identity'] = [before.st_dev, before.st_ino, md_before.st_dev, md_before.st_ino]
    row['consistency'] = check
    row['progress'] = measured
    row['sync'] = sync
    if (operation in ACTIONS - {'idle', 'frozen', 'delayed'} and measured is None
            and (sync is None or sync['state'] != 'paused')):
        row['issues'].append('Operation progress unavailable.')
    if operation is not None and operation not in ACTIONS:
        row['issues'].append('Unrecognized operation reported by the kernel.')

    state, count, degraded = row['array_state'], row['expected_members'], row['degraded_members']
    complete = row['members_complete'] and all(
        item['flags'] is not None and item['slot_known'] for item in row['members'])
    assigned = {item['slot'] for item in row['members'] if item['slot'] is not None}
    in_sync = {item['slot'] for item in row['members'] if item['slot'] is not None
               and item['flags'] and 'in_sync' in item['flags'] and 'faulty' not in item['flags']}
    if not complete:
        row['issues'].append('Member status or slot information is incomplete.')
    if state in INACTIVE:
        row['assessment'] = 'inactive'
    elif state in ACTIVE and count and row['level']:
        if complete and all(index < count for index in assigned):
            if count <= MAX_MEMBERS:
                row['missing_slots'] = sorted(set(range(count)) - assigned)
            if degraded is not None and count - len(in_sync) != degraded:
                row['issues'].append('Member states and the kernel degradation count disagree.')
            elif degraded is not None:
                row['assessment'] = 'degraded' if degraded else 'active'
            elif (row['level'] in {'raid0', 'linear'} and len(assigned) == count
                  and all(not {'faulty', 'blocked', 'spare'}.intersection(item['flags'])
                          for item in row['members'])):
                row['assessment'] = 'active'
        elif complete:
            row['issues'].append('Member slots exceed the reported array size.')
    if row['assessment'] == 'unknown':
        row['issues'].append('Array condition could not be confirmed.')
    return row


def collect(mounts, *, sys_root=Path('/sys'), proc_root=Path('/proc')):
    names, issues = set(), []
    try:
        with directory(proc_root) as proc:
            mdstat = read_at(proc, 'mdstat', 65536)
        if not mdstat.startswith('Personalities :'):
            raise ValueError('Unrecognized mdstat header')
        names.update(re.findall(r'^([A-Za-z0-9][A-Za-z0-9_.!+:-]{0,63})[ \t]+:', mdstat, re.MULTILINE))
        names.discard('Personalities')
    except READ_ERRORS:
        issues.append('The kernel RAID listing in /proc/mdstat is unavailable.')
    try:
        with os.scandir(sys_root / 'block') as entries:
            for index, entry in enumerate(islice(entries, MAX_BLOCK_ENTRIES + 1)):
                if index == MAX_BLOCK_ENTRIES:
                    issues.append('The block device inventory was truncated.')
                    break
                if NAME.fullmatch(entry.name) and (sys_root / 'block' / entry.name / 'md').is_dir():
                    names.add(entry.name)
                if len(names) > MAX_ARRAYS:
                    break
    except READ_ERRORS:
        issues.append('The sysfs block device inventory is unavailable.')
    if len(names) > MAX_ARRAYS:
        issues.append('The RAID array inventory was truncated.')
    from .raid_member_health import boot_identity

    boot = boot_identity(proc_root) if names else None
    arrays = [read_array(name, sys_root, boot) for name in sorted(names)[:MAX_ARRAYS]]
    for array in arrays:
        array['redundancy'] = redundancy(array)
        if array['device']:
            array['mounts'] = [row['target'] for row in mounts if row['device'] == array['device']][:16]
    from .raid_filesystems import collect as filesystem_impact

    filesystem_impact(arrays, mounts, sys_root)
    return {'state': ('partial' if arrays else 'unavailable') if issues or any(
                array['issues'] for array in arrays) else 'available',
            'arrays': arrays, 'issues': issues,
            'limitations': ['Current Linux md kernel evidence. Active describes the array, not physical disk or filesystem health.',
                            'The direct mount list uses current device numbers. Filesystem impact also follows verified kernel block dependencies.']}


def validate(report):
    """Validate the additive RAID section from the Filesystems worker."""
    def strings(values, limit, width=256):
        if (not isinstance(values, list) or len(values) > limit
                or any(not isinstance(value, str) or len(value) > width for value in values)):
            raise ValueError('Invalid RAID text list')

    def counter(value):
        if type(value) is not int or not 0 <= value < 2**64:
            raise ValueError('Invalid RAID counter')

    if report['state'] not in {'available', 'partial', 'unavailable'}:
        raise ValueError('Invalid RAID coverage state')
    strings(report['issues'], 8)
    strings(report['limitations'], 8)
    arrays = report['arrays']
    if not isinstance(arrays, list) or len(arrays) > MAX_ARRAYS:
        raise ValueError('Invalid RAID inventory')
    names = set()
    for row in arrays:
        name = match(row['name'], NAME)
        if name in names or row['assessment'] not in {'active', 'degraded', 'inactive', 'unknown'}:
            raise ValueError('Invalid RAID array identity or assessment')
        names.add(name)
        for key, pattern in (('device', NUMBER), ('array_state', TOKEN), ('level', TOKEN), ('action', TOKEN)):
            if row[key] is not None:
                match(row[key], pattern)
        for key in ('expected_members', 'degraded_members'):
            if row[key] is not None:
                counter(row[key])
        if row.get('layout') is not None:
            counter(row['layout'])
        for key in ('reshaping', 'resync_pending'):
            if row.get(key) is not None and type(row[key]) is not bool:
                raise ValueError('Invalid RAID checkpoint state')
        strings(row['issues'], 8)
        strings(row['mounts'], 16, 4096)
        if 'filesystem_impact' in row:
            from .raid_filesystems import validate as validate_filesystems

            validate_filesystems(row['filesystem_impact'], row)
        if type(row['members_complete']) is not bool or not isinstance(row['members'], list) or len(row['members']) > MAX_MEMBERS:
            raise ValueError('Invalid RAID member inventory')
        for member in row['members']:
            match(member['name'], NAME)
            if type(member['slot_known']) is not bool:
                raise ValueError('Invalid RAID slot state')
            if member['slot'] is not None:
                counter(member['slot'])
            if member['flags'] is not None:
                strings(member['flags'], 16, 32)
            if (binding := member.get('disk_link')) is not None:
                from .raid_member_health import validate as validate_link

                validate_link(binding)
                if binding['array'] != name or binding['member'] != member['name']:
                    raise ValueError('RAID disk reference differs from observed membership.')
        if (slots := row['missing_slots']) is not None:
            if not isinstance(slots, list) or len(slots) > MAX_MEMBERS:
                raise ValueError('Invalid RAID missing slots')
            for index in slots:
                counter(index)
        if (sample := row['progress']) is not None:
            done, total = sample['completed_sectors'], sample['total_sectors']
            counter(done)
            counter(total)
            if sample != progress(f'{done}/{total}'):
                raise ValueError('Invalid RAID progress')
        if (identity := row.get('kernel_identity')) is not None:
            if not isinstance(identity, list) or len(identity) != 4:
                raise ValueError('Invalid RAID kernel identity')
            for value in identity:
                counter(value)
        if (sync := row.get('sync')) is not None:
            if (sync['state'] not in {'paused', 'observed', 'unknown', 'completed_range'}
                    or sync['eta_confidence'] not in {'estimate', 'unknown'}):
                raise ValueError('Invalid RAID sync status')
            strings([sync['reason']], 1)
            for key in ('speed_kib_s', 'eta_seconds', 'limit_sectors'):
                value = sync[key]
                if value is not None and not (key == 'limit_sectors' and value == 'max'):
                    counter(value)
            parsed = sync_status(row['action'], sample, sync['speed_kib_s'], sync['limit_sectors'],
                                 delayed=sync['state'] == 'paused' and sample is None)
            if sync != parsed:
                raise ValueError('Inconsistent RAID sync status')
        if 'consistency' in row:
            check = row['consistency']
            count = check['mismatch_sectors']
            if count is not None:
                counter(count)
            for key in ('policy', 'last_action'):
                if check[key] is not None:
                    match(check[key], TOKEN)
            expected = ('not_applicable' if row['level'] in {'linear', 'raid0'} else
                        'mismatch' if count else 'in_progress' if row['action'] in {'check', 'repair', 'resync'}
                        else 'unknown' if count is None else 'zero_reported')
            if check['state'] != expected or expected == 'not_applicable' and count is not None:
                raise ValueError('Inconsistent RAID mismatch assessment')
        if 'redundancy' in row and row['redundancy'] != redundancy(row):
            raise ValueError('Inconsistent RAID redundancy assessment')
