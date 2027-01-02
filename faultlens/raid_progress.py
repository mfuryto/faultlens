"""Kernel-reported RAID speed and bounded comparisons of consecutive readings."""
import time
from pathlib import Path

from .processes import natural

OPERATIONS = {'recover', 'recovery', 'resync'}
INTERVAL_SECONDS = 16
WAIT_SECONDS = 2 * INTERVAL_SECONDS
LIMIT = ('ETA projects the current kernel rate over the remaining 512-byte sectors. '
         'The rate can change. A pause, an intentional limit or incomplete observations can affect the result.')


def kernel_limit(value):
    return 'max' if value == 'max' else natural(value)


def describe(action, progress, speed, limit, *, delayed=False):
    """Convert md sysfs observations without inferring a stall from a single read."""
    if delayed or action in {'frozen', 'delayed'}:
        state, note = 'paused', 'The kernel reported a frozen or delayed operation.'
    elif action not in OPERATIONS or progress is None:
        state, note = 'unknown', 'Comparable rebuild or resync progress is unavailable.'
    else:
        remaining = progress['total_sectors'] - progress['completed_sectors']
        if remaining == 0:
            state, note = 'completed_range', 'The reported range has been processed.'
        elif type(limit) is int and progress['completed_sectors'] >= limit:
            state, note = 'paused', 'The kernel counter reached its configured sync limit.'
        else:
            state = 'observed'
            note = 'A single reading cannot establish whether progress has stalled.'
        if state == 'observed' and speed and (limit == 'max' or type(limit) is int and limit >= progress['total_sectors']):
            denominator = 2 * speed
            eta = (remaining + denominator - 1) // denominator
            return {'state': state, 'speed_kib_s': speed, 'limit_sectors': limit,
                    'eta_seconds': eta, 'eta_confidence': 'estimate', 'reason': note}
        if state == 'observed' and limit is None:
            note = 'The sync limit is unavailable. The time remaining cannot be estimated reliably.'
        elif state == 'observed' and type(limit) is int and limit < progress['total_sectors']:
            note = 'The configured sync limit is below the end of this operation.'
    return {'state': state, 'speed_kib_s': speed if state in {'observed', 'completed_range'} else None,
            'limit_sectors': limit, 'eta_seconds': None, 'eta_confidence': 'unknown', 'reason': note}


def comparison_key(row):
    if (row.get('action') not in OPERATIONS or row.get('progress') is None
            or (row.get('sync') or {}).get('state') not in {'observed', 'completed_range'}
            or row.get('kernel_identity') is None or not row.get('device') or not row.get('members_complete')
            or row.get('array_state') not in {'active', 'active-idle', 'clean'}
            or not row.get('level') or row.get('expected_members') is None
            or any(not member.get('slot_known') or member.get('flags') is None for member in row['members'])):
        return None
    members = [(member['name'], member['slot'], member['flags']) for member in row['members']]
    return (row['kernel_identity'], row['device'], row['level'], row['expected_members'],
            row['action'], row['progress']['total_sectors'], row['sync']['limit_sectors'], members)


def assess(samples):
    """Classify repeated observations of one unfinished operation."""
    first_time, first = samples[0]
    last_time, last = samples[-1]
    elapsed = last_time - first_time
    latest_status = last.get('sync') or {}
    result = {'state': 'unknown', 'elapsed_seconds': round(elapsed, 1), 'observed_speed_kib_s': None,
              'reason': latest_status.get('reason', 'No active rebuild or resync could be verified.')}
    if latest_status.get('state') == 'paused':
        return {**result, 'state': 'paused'}
    key = comparison_key(first)
    if len(samples) < 2:
        return result
    if key is None or any(comparison_key(row) != key for _, row in samples[1:]):
        return {**result, 'reason': 'The operation, array identity or coverage changed between readings.'}
    positions = [row['progress']['completed_sectors'] for _, row in samples]
    if elapsed <= 0 or positions != sorted(positions):
        return {**result, 'reason': 'The observation times or progress counters did not advance consistently.'}
    if positions[-1] > positions[0]:
        return {**result, 'state': 'advancing', 'observed_speed_kib_s': round((positions[-1] - positions[0]) / (2 * elapsed), 2),
                'reason': 'The kernel completion counter advanced during the observation.'}
    sync = last['sync']
    if (len(samples) >= 3 and elapsed >= 30 and sync['state'] == 'observed'
            and (sync['limit_sectors'] == 'max' or type(sync['limit_sectors']) is int
                 and sync['limit_sectors'] >= last['progress']['total_sectors'])
            and all(row['sync']['speed_kib_s'] == 0 for _, row in samples)):
        return {**result, 'state': 'possible_stall',
                'reason': 'The completion counter stayed unchanged and the kernel repeatedly reported zero speed. '
                          'This suggests a stall or a wait for I/O.'}
    return {**result, 'reason': 'No advancement was observed, but the readings cannot distinguish a stall from a slow or limited operation.'}


def watch(array, *, read=None, clock=time.monotonic, sleep=time.sleep):
    from .raid_metadata import validate_name
    from .raid_status import read_array

    validate_name(array)
    if read is None:
        read = lambda name: read_array(name, Path('/sys'))
    initial = read(array)
    samples = [(clock(), initial)]
    key = comparison_key(initial)
    if key is not None and initial['sync']['state'] != 'completed_range':
        for _ in range(2):
            sleep(INTERVAL_SECONDS)
            row = read(array)
            samples.append((clock(), row))
            if comparison_key(row) != key or row['sync']['state'] == 'completed_range':
                break
    latest = samples[-1][1]
    assessment = assess(samples)
    sync = latest.get('sync')
    if sync is not None and sync['eta_seconds'] is not None and len(samples) > 1:
        measured = assessment['observed_speed_kib_s']
        rate = sync['speed_kib_s']
        if measured is None or not rate / 2 <= measured <= rate * 2:
            sync = {**sync, 'eta_seconds': None, 'eta_confidence': 'unknown',
                    'reason': 'The kernel rate and the observed progress did not support a consistent time estimate.'}
    return {'schema_version': 1, 'command': 'raid-progress', 'array': array,
            'action': latest.get('action'), 'progress': latest.get('progress'), 'sync': sync,
            'assessment': assessment, 'samples': len(samples), 'limit': LIMIT}
