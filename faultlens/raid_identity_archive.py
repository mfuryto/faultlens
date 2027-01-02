"""Private, bounded point observations of verified Linux md member bindings."""
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import time

from .journal import BOOT_ID, MAX_REALTIME_US, reject_constant, unique_object
from .local_storage import private_directory, read_private, replace_private
from .raid_identity import serial_identity, sysfs_wwn, wwn
from .raid_member_health import NAME, boot_identity, read, recheck
from .raid_status import collect

ARCHIVE = 'raid-identities.json'
MAX_BYTES = 4 * 1024 * 1024
MAX_ROWS = 4096
RETENTION_US = 90 * 24 * 3600 * 1_000_000


def identifiers(proof, serial_directory):
    number = sysfs_wwn(proof['wwid'])
    result = {'wwn': number} if number else {}
    if serial_directory is not None:
        try:
            serial = read(serial_directory / 'serial')
        except (OSError, ValueError):
            return result
        try:
            model = read(serial_directory / 'model')
        except (OSError, ValueError):
            model = ''
        result.update(serial_identity(serial, model))
    return result


def storage_key(proof, target, sys_root):
    """Optional exact Storage series key, including boot and diskseq for boot-only disks."""
    from .disk_history import series_key
    from .disk_inventory import describe

    try:
        disk = describe(target.name, sys_root, proof['boot_id'])
    except (OSError, ValueError, RuntimeError):
        return None
    if (disk['device'] != proof['disk_device'] or disk['inode'] != proof['disk_inode']
            or disk['wwid'] != proof['wwid'] or disk['diskseq'] != proof['diskseq']
            or disk['protocol'] != target.protocol):
        return None
    return series_key(disk)


def read_binding(proof, sys_root, proc_root):
    target = recheck(proof, sys_root=sys_root, proc_root=proc_root)
    block = (sys_root / 'dev/block' / proof['member_device']).resolve(strict=True)
    disk = block.parent if (block / 'partition').is_file() else block
    serial_directory = disk.parent if target.protocol == 'nvme' else (disk / 'device').resolve()
    if not serial_directory.is_relative_to(sys_root / 'devices'):
        serial_directory = None
    observed = identifiers(proof, serial_directory)
    key = storage_key(proof, target, sys_root)
    if (recheck(proof, sys_root=sys_root, proc_root=proc_root) != target
            or observed != identifiers(proof, serial_directory)):
        raise ValueError('Disk identity changed during recording')
    if key and storage_key(proof, target, sys_root) != key:
        key = None
    return target.name, observed, key


def validate(row):
    fields = {'boot_id', 'realtime_us', 'monotonic_us', 'array', 'member', 'disk', 'identifiers'}
    if (not isinstance(row, dict) or set(row) - {'storage_key'} != fields
            or ('storage_key' in row and (not isinstance(row['storage_key'], str)
                                          or not re.fullmatch('[a-f0-9]{64}', row['storage_key'])))
            or type(row['realtime_us']) is not int or not 0 < row['realtime_us'] <= MAX_REALTIME_US
            or type(row['monotonic_us']) is not int or not 0 <= row['monotonic_us'] <= row['realtime_us']
            or not isinstance(row['boot_id'], str) or not BOOT_ID.fullmatch(row['boot_id']) or row['boot_id'] == '0' * 32
            or any(not isinstance(row[key], str) or not NAME.fullmatch(row[key]) for key in ('array', 'member', 'disk'))):
        raise ValueError('Invalid RAID identity observation')
    ids = row['identifiers']
    if not isinstance(ids, dict) or set(ids) - {'wwn', 'serial', 'model'}:
        raise ValueError('Invalid archived disk identifiers')
    expected = serial_identity(ids.get('serial'), ids.get('model'))
    if 'wwn' in ids and isinstance(ids['wwn'], str) and re.fullmatch(r'(?:0x|eui\.)[a-f0-9]{16}', ids['wwn']):
        if wwn(ids['wwn'][-16:]):
            expected['wwn'] = ids['wwn']
    if not expected or ids != expected:
        raise ValueError('Invalid archived disk identifiers')
    return row


def read_rows(directory):
    value = json.loads(read_private(directory, ARCHIVE, MAX_BYTES), object_pairs_hook=unique_object,
                       parse_constant=reject_constant)
    if (not isinstance(value, dict) or set(value) != {'version', 'rows'} or type(value['version']) is not int
            or value['version'] != 1 or not isinstance(value['rows'], list) or len(value['rows']) > MAX_ROWS):
        raise ValueError('Unsupported RAID identity archive')
    return [validate(row) for row in value['rows']]


class Archive:
    def __init__(self, base=None):
        self.base = Path(base) if base is not None else Path(pwd.getpwuid(os.geteuid()).pw_dir) / '.local' / 'state'

    def load(self):
        directory = private_directory(self.base, 'faultlens')
        try:
            return read_rows(directory)
        finally:
            os.close(directory)

    def append(self, rows):
        if not rows or len(rows) > MAX_ROWS:
            raise ValueError('Invalid RAID identity observation batch')
        for row in rows:
            validate(row)
        directory = private_directory(self.base, 'faultlens', create=True)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                retained = read_rows(directory)
            except FileNotFoundError:
                retained = []
            history = sorted(retained + rows, key=lambda row: row['realtime_us'])
            threshold = history[-1]['realtime_us'] - RETENTION_US
            if any(row['realtime_us'] < threshold for row in rows):
                raise ValueError('Observation falls outside archive retention')
            history = [row for row in history[-MAX_ROWS:] if row['realtime_us'] >= threshold]
            if not all(row in history for row in rows):
                raise ValueError('Observation falls outside archive retention')
            payload = json.dumps({'version': 1, 'rows': history}, separators=(',', ':')).encode()
            if len(payload) > MAX_BYTES:
                raise ValueError('RAID identity archive exceeds its size limit')
            replace_private(directory, ARCHIVE, payload)
            return len(history)
        finally:
            os.close(directory)


def load():
    try:
        rows = Archive().load()
    except FileNotFoundError:
        return [], {'state': 'not_recorded',
                    'reason': 'No saved RAID identities for this account. Use faultlens record-raid-identity to capture them.'}
    except (OSError, ValueError, KeyError, RecursionError):
        return [], {'state': 'unavailable', 'reason': 'The local RAID identity archive could not be read or validated.'}
    return rows, {'state': 'available', 'observations': len(rows),
                  'reason': 'Saved bindings are point observations. Gaps between recordings remain unknown.'}


def record(*, archive=None, sys_root=Path('/sys'), proc_root=Path('/proc'),
           clock=time.time_ns, monotonic=time.monotonic_ns):
    try:
        boot = boot_identity(proc_root)
        inventory = collect((), sys_root=sys_root, proc_root=proc_root)
        rows = []
        skipped = 0
        for array in inventory['arrays']:
            for member in array['members']:
                proof = member.get('disk_link')
                try:
                    if not boot or not proof or proof['boot_id'] != boot:
                        raise ValueError('No verified current RAID member binding')
                    disk, stable_ids, key = read_binding(proof, sys_root, proc_root)
                    if not stable_ids:
                        raise ValueError('Stable disk identifiers unavailable')
                except (OSError, ValueError):
                    skipped += 1
                    continue
                rows.append({'boot_id': boot, 'realtime_us': clock() // 1000, 'monotonic_us': monotonic() // 1000,
                             'array': array['name'], 'member': member['name'], 'disk': disk, 'identifiers': stable_ids,
                             **({'storage_key': key} if key else {})})
        if not rows:
            return {'state': 'unavailable', 'reason': 'No RAID member had a verified binding and readable WWN or serial.',
                    'members_skipped': skipped}
        retained = (archive if archive is not None else Archive()).append(rows)
    except (OSError, ValueError, KeyError, RecursionError):
        return {'state': 'unavailable', 'reason': 'Could not save the RAID identity archive.'}
    return {'state': 'recorded', 'members_recorded': len(rows), 'members_skipped': skipped,
            'observations_retained': retained, 'inventory_state': inventory['state']}


def links(rows, array, member, reference, identity, *, stopped_at=None):
    """Keep archive observations separate from identification by the incident journal."""
    from .journal import CLOCK_MAPPING_TOLERANCE_US
    from .raid_identity import relationship

    maximum_gap = 30 * 60 * 1_000_000
    result = {'status': 'Unknown', 'reason': 'No saved disk binding could be linked to this event.',
              'event_observation': None, 'related_observations': []}
    if not rows or not member or not identity:
        return result
    if identity['status'] == 'Uncertain':
        return {**result, 'status': 'Uncertain', 'reason': 'The journal identity is unresolved. Archived names cannot resolve it.'}
    ids = identity['identifiers']
    nearby = []
    for row in rows:
        if (row['boot_id'], row['array'], row['member']) != (reference['boot_id'], array, member):
            continue
        mono_delta = row['monotonic_us'] - reference['monotonic_us']
        real_delta = row['realtime_us'] - reference['realtime_us']
        if (abs(mono_delta) <= maximum_gap and abs(real_delta - mono_delta) <= CLOCK_MAPPING_TOLERANCE_US
                and (stopped_at is None or row['monotonic_us'] > stopped_at)):
            nearby.append(row)
    preceding = [row for row in nearby if row['monotonic_us'] < reference['monotonic_us']
                 and row['realtime_us'] < reference['realtime_us']]
    if not ids and not preceding:
        return {**result, 'reason': 'No preceding observation of this array and member in the same boot. Names can be reused.'}
    if preceding:
        nearest = max(preceding, key=lambda row: row['monotonic_us'])
        relation = relationship(ids, nearest['identifiers'])
        if relation == 'different':
            return {**result, 'status': 'Uncertain', 'reason': 'The journal and nearby saved member identity disagree.'}
        if not ids or relation == 'same':
            if any(row['monotonic_us'] >= nearest['monotonic_us']
                   and (not ids or row['monotonic_us'] <= reference['monotonic_us'])
                   and (relationship(nearest['identifiers'], row['identifiers']) != 'same'
                        or row.get('storage_key') and nearest.get('storage_key')
                        and row['storage_key'] != nearest['storage_key']) for row in nearby):
                return {**result, 'status': 'Uncertain', 'reason': 'Nearby saved bindings disagree. The disk present at the event is unresolved.'}
            if ids:
                supported = bool(ids.get('wwn') and ids['wwn'] == nearest['identifiers'].get('wwn'))
                result.update(status='Supported' if supported else 'Possible', event_observation=nearest,
                              reason='Journal identifiers agree with a preceding binding of this array member.')
            else:
                result.update(status='Possible', event_observation=nearest,
                              reason='This member was recorded earlier in the same boot. The archive cannot establish continuous membership.')
                ids = nearest['identifiers']

    by_location = {}
    joined_ids = dict(ids)
    disagreement = False
    for row in rows:
        key = (row['boot_id'], row['array'], row['member'], row['disk'])
        if key[:3] == (reference['boot_id'], array, member):
            continue
        previous = row['identifiers']
        relation = relationship(ids, previous)
        same_wwn = bool(ids.get('wwn') and ids['wwn'] == previous.get('wwn'))
        same_serial_model = bool(ids.get('serial') and ids['serial'] == previous.get('serial')
                                 and ids.get('model') and ids['model'] == previous.get('model'))
        if relation == 'different' and (same_wwn or same_serial_model):
            strength = 'Uncertain'
        elif relation == 'same' and (same_wwn or same_serial_model):
            strength = 'Supported' if same_wwn and identity['identifiers'].get('wwn') else 'Possible'
        else:
            continue
        if relationship(joined_ids, previous) == 'different':
            disagreement = True
        else:
            joined_ids.update(previous)
        key += (previous.get('wwn'), previous.get('serial'), previous.get('model'))
        existing = by_location.get(key)
        if (not existing or strength == 'Uncertain' or
                existing['match'] != 'Uncertain' and existing['realtime_us'] < row['realtime_us']):
            by_location[key] = {**row, 'match': strength}
    matches = sorted(by_location.values(), key=lambda row: (row['match'] != 'Uncertain', -row['realtime_us']))
    if matches:
        if disagreement:
            matches = [{**row, 'match': 'Uncertain'} for row in matches]
        statuses = {row['match'] for row in matches}
        status = 'Uncertain' if 'Uncertain' in statuses else 'Supported' if 'Supported' in statuses else 'Possible'
        reason = {
            'Uncertain': 'Some saved bindings share an identifier but disagree on another. Those observations are ambiguous.',
            'Supported': 'The journal and saved binding report the same WWN. Each observation applies to its own boot and time.',
            'Possible': 'The journal and saved binding report the same serial and model. A unique WWN was not corroborated.',
        }[status]
        if result['event_observation'] and not identity['identifiers'] and status == 'Possible':
            reason = 'Saved identifiers match other observations, but the event itself only has a nearby saved binding.'
        result.update(status=status, reason=reason, related_observations=matches[:4], observations_omitted=len(matches) > 4)
    return result
