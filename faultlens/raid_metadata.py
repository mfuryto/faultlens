"""Explicit mdadm reads and conservative comparison of on-disk event counters."""
from dataclasses import dataclass
from pathlib import Path
import re
import time

from .device_health import DEVICE_ID
from .processes import natural
from .raid_member_health import inode, read
from .raid_status import NAME, READ_ERRORS, attribute, directory, topology

UUID = re.compile(r'(?:[0-9a-fA-F]{8}:){3}[0-9a-fA-F]{8}')
FORMATS = {'0.90', '1.0', '1.1', '1.2'}
MAX_READS = 32
LIMIT = ('The event counter is on-disk RAID metadata. A matching UUID on a detached device '
         'can indicate previous membership or a copy. Counter age alone cannot establish data integrity '
         'or that a device can safely rejoin.')
READ_REASONS = {'missing': 'mdadm is unavailable.', 'permission_denied': 'Access to the block device was denied.',
                'timeout': 'The mdadm read timed out.', 'device_changed': 'The block device identity changed.',
                'output_limit': 'The mdadm output exceeded the collection limit.'}


def validate_name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError('Use a literal Linux block device name, without /dev/.')
    return value


def uuid(value):
    if not UUID.fullmatch(value) or set(value.lower()) <= {'0', ':'}:
        raise ValueError('Invalid RAID UUID')
    return value.lower()


def kernel_uuid(value):
    if re.fullmatch(r'[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}', value):
        raw = value.replace('-', '')
        value = ':'.join(raw[index:index + 8] for index in range(0, 32, 8))
    return uuid(value)


def fields(text, separator, keys):
    if len(text.encode()) > 32768:
        raise ValueError('RAID metadata output limit')
    found = {}
    for line in text.splitlines():
        key, _, value = line.strip().partition(separator)
        key = key.rstrip()
        if key in keys:
            if key in found:
                raise ValueError('Conflicting RAID metadata fields')
            found[key] = value.strip()
    return found


def examine(text):
    values = fields(text, ':', {'Version', 'Magic', 'Array UUID', 'UUID', 'Events', 'Checksum', 'Device Role'})
    version = values.get('Version')
    legacy = version is not None and re.fullmatch(r'0\.90\.\d{2}', version)
    if legacy:
        version = '0.90'
    if version not in FORMATS or values.get('Magic', '').lower() != 'a92b4efc':
        raise ValueError('Unsupported RAID superblock format')
    if not re.fullmatch(r'[a-fA-F0-9]{1,16}\s*-\s*correct', values.get('Checksum', '')):
        raise ValueError('Unverified RAID superblock checksum')
    key = 'UUID' if legacy else 'Array UUID'
    reported = values.get(key, '').split(' ', 1)[0] if legacy else values.get(key, '')
    events = values.get('Events', '')
    if legacy and '.' in events:
        high, low = map(natural, events.split('.'))
        if high >= 2**32 or low >= 2**32:
            raise ValueError('Invalid RAID event counter')
        counter = (high << 32) + low
    else:
        counter = natural(events) if events else None
    role = values.get('Device Role', '')
    active = re.fullmatch(r'Active device ([0-9]{1,10})', role)
    return {'array_uuid': uuid(reported), 'events': counter, 'metadata_version': version,
            'recorded_role': role if active or role in {'spare', 'faulty', 'journal'} else None}


@dataclass(frozen=True)
class Block:
    name: str
    device: str
    identity: tuple


def block(path, sys_root):
    target = path.resolve(strict=True)
    if not target.is_relative_to(sys_root / 'devices'):
        raise ValueError('Block device outside kernel inventory')
    name = validate_name(target.name)
    number = read(target / 'dev')
    if not DEVICE_ID.fullmatch(number) or (sys_root / 'dev/block' / number).resolve(strict=True) != target:
        raise ValueError('Inconsistent kernel block device identity')
    return Block(name, number, tuple(inode(target)))


def snapshot(array, candidate, sys_root):
    path = sys_root / 'block' / array
    target = block(path, sys_root)
    if target.name != array:
        raise ValueError('Array name changed')
    md_path = path.resolve(strict=True) / 'md'
    with directory(md_path) as md:
        status = topology(md)
        version = attribute(md, 'metadata_version', lambda value: value)
        identity = attribute(md, 'uuid', kernel_uuid) if version in {'1.0', '1.1', '1.2'} else None
    members = []
    for row in status['members']:
        try:
            member = block(md_path / ('dev-' + row['name']) / 'block', sys_root)
            if member.name.replace('/', '!') != row['name']:
                raise ValueError('Member identity differs from kernel name')
        except READ_ERRORS:
            member = None
        members.append(member)
    try:
        selected = block(sys_root / 'class/block' / candidate, sys_root) if candidate else None
    except READ_ERRORS:
        selected = None
    return target, status, version, identity, members, selected


def collect(array, candidate=None, runner=None, *, sys_root=Path('/sys')):
    from .commands import CommandRunner

    validate_name(array)
    if candidate is not None:
        validate_name(candidate)
    report = {'schema_version': 1, 'command': 'raid-metadata', 'state': 'unavailable', 'array': array,
              'array_uuid': None, 'metadata_version': None, 'members': [], 'issues': [], 'limit': LIMIT}
    issues = report['issues']
    try:
        initial = snapshot(array, candidate, sys_root)
    except READ_ERRORS:
        issues.append('The array or selected candidate could not be verified in the kernel inventory.')
        return report
    target, status, version, observed_uuid, members, selected = initial
    if selected == target:
        issues.append('Select a member or a separate candidate device.')
        return report
    report['metadata_version'] = version
    read_native = getattr(runner or CommandRunner(), 'read_raid_metadata', None)
    if read_native is None:
        issues.append('The mdadm collector is unavailable.')
        return report
    deadline = time.monotonic() + 10

    def metadata(target, parser, detail=False):
        if target is None:
            return {}, 'Kernel block device identity is unavailable.'
        if time.monotonic() >= deadline:
            return {}, 'The metadata collection time limit was reached.'
        result = read_native(target.name, target.device, detail=detail)
        if result.state == 'completed' and result.returncode != 0 and any(
                message in (result.stderr or '').lower() for message in
                ('permission denied', 'must be super-user', 'operation not permitted')):
            return {}, READ_REASONS['permission_denied']
        if result.state != 'completed' or result.returncode != 0:
            return {}, READ_REASONS.get(result.state, 'mdadm returned no usable metadata with existing access.')
        try:
            return parser(result.stdout), None
        except (ValueError, TypeError):
            return {}, 'mdadm metadata was incomplete, unsupported or failed validation.'

    def detail_export(text):
        return {'array_uuid': uuid(fields(text, '=', {'MD_UUID'}).get('MD_UUID', ''))}

    identity, reason = ({'array_uuid': observed_uuid}, None) if observed_uuid else metadata(target, detail_export, detail=True)
    if reason:
        issues.append(reason)
    report.update(identity)
    current = list(zip(status['members'], members))
    if len(current) > MAX_READS:
        issues.append('Only the first 32 current members were examined.')
    if not status['members_complete']:
        issues.append('The kernel member inventory is incomplete.')
    chosen = current[:MAX_READS]
    if candidate and not any(row['name'] == candidate for row, _ in current) and selected not in [
            device for device in members if device is not None]:
        chosen.append(({'name': candidate, 'flags': None}, selected))
    rows = report['members']
    for index, (row, device) in enumerate(chosen):
        values, reason = metadata(device, examine)
        rows.append({'name': row['name'], 'kernel_member': index < min(len(current), MAX_READS),
                     'array_uuid': None, 'metadata_version': None, 'events': None, 'recorded_role': None,
                     'membership': 'unknown', 'counter_state': 'unknown', 'reference_events': None,
                     'reason': reason, **values})
    references = [i for i, (row, _) in enumerate(current[:MAX_READS])
                  if row['flags'] and 'in_sync' in row['flags'] and 'faulty' not in row['flags']
                  and 'blocked' not in row['flags']]
    can_compare = (status['members_complete'] and len(current) <= MAX_READS
                   and status['array_state'] in {'active', 'active-idle', 'clean', 'readonly', 'read-auto'}
                   and (status['action'] == 'idle' or
                        status['action'] is None and status['level'] in {'raid0', 'linear'})
                   and version in FORMATS
                   and all(row['flags'] is not None for row, _ in current))
    repeated = {}
    if identity and can_compare and references:
        for index, (row, (_, device)) in enumerate(zip(rows, chosen)):
            if row['array_uuid'] == report['array_uuid'] and row['metadata_version'] == version and row['events'] is not None:
                observed = {field: row[field] for field in ('array_uuid', 'metadata_version', 'events', 'recorded_role')}
                repeat, reason = metadata(device, examine)
                if repeat == observed:
                    repeated[index] = row['events']
                elif repeat:
                    row.update(dict.fromkeys(observed))
                    row['reason'] = 'On-disk metadata changed during the comparison.'
                else:
                    row['reason'] = reason
    final_identity = identity if observed_uuid else metadata(target, detail_export, detail=True)[0]
    try:
        stable = snapshot(array, candidate, sys_root) == initial and final_identity == identity
    except READ_ERRORS:
        stable = False
    if not stable:
        issues.append('Array identity or membership changed, or could not be verified after the reads.')
        report.update(array_uuid=None, members=[])
        return report
    for index, row in enumerate(rows):
        if row['kernel_member']:
            row['membership'] = 'current'
        if not report['array_uuid'] or not row['array_uuid']:
            continue
        if row['array_uuid'] != report['array_uuid']:
            if not row['kernel_member']:
                row['membership'] = 'different_array'
            row['reason'] = 'On-disk UUID differs from the selected array UUID.'
            continue
        if not row['kernel_member'] and status['members_complete']:
            row['membership'] = 'previous_indicated'
        peers = [repeated.get(i) for i in references if i != index]
        if index in repeated and peers and None not in peers and len(set(peers)) == 1:
            reference = peers[0]
            row['reference_events'] = reference
            row['counter_state'] = ('older' if row['events'] < reference
                                    else 'matching' if row['events'] == reference else 'unknown')
            if row['counter_state'] == 'unknown':
                row['reason'] = 'The counter exceeds the in-sync peer evidence.'
        elif row['reason'] is None:
            row['reason'] = 'No stable, agreeing in-sync peer counter for this UUID and metadata format.'
    report['state'] = 'partial' if issues or any(row['reason'] for row in rows) else 'available'
    return report


def detail(report):
    memberships = {'current': 'Current kernel member', 'previous_indicated': 'Possible previous member · matching UUID',
                   'different_array': 'Different on-disk array UUID', 'unknown': 'Unknown'}
    counters = {'older': 'Older than in-sync peers', 'matching': 'Matches in-sync peers', 'unknown': 'Unknown'}
    rows = []
    for member in report['members']:
        events = member['events'] if member['events'] is not None else 'Unknown'
        row = f"{member['name']} | {memberships[member['membership']]} | Events {events} | {counters[member['counter_state']]}"
        if member['array_uuid']:
            row += f" | UUID {member['array_uuid']}"
        if member['reference_events'] is not None:
            row += f" | Peer counter {member['reference_events']}"
        if member['recorded_role']:
            row += ' | Recorded role ' + member['recorded_role']
        if member['reason']:
            row += ' | ' + member['reason']
        rows.append(row)
    return {'Array': report['array'], 'Array UUID': report['array_uuid'] or 'Unknown',
            'Metadata format': report['metadata_version'] or 'Unknown', 'Coverage': report['state'].capitalize(),
            'Members and candidate': rows or ['No member metadata available.'],
            'Collection issues': report['issues'], 'Evidence limits': report['limit']}
