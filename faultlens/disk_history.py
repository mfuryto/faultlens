"""Explicit, private history of verified Storage disk observations."""
from collections import Counter, defaultdict
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import time

from .device_health import ATA, NVME, METRIC_BOUNDS, NVME_WARNINGS
from .disk_inventory import MAX_DISKS, validate_binding
from .journal import MAX_REALTIME_US, reject_constant, unique_object
from .local_storage import private_directory, read_private, replace_private
from .raid_identity import sysfs_wwn

ARCHIVE = 'disk-health.json'
MAX_BYTES = 4 * 1024 * 1024
MAX_ROWS = 4096
RETENTION_US = 90 * 86400 * 1_000_000
GAP_US = 30 * 3600 * 1_000_000
FIELDS = {'identity', 'device', 'protocol', 'checked_at_us', 'state', 'metrics'}
VERDICTS = {'reported_pass': 'Reported pass', 'unknown': 'Verdict unknown', 'warning': 'Warning'}


def state_base():
    return Path(pwd.getpwuid(os.geteuid()).pw_dir) / '.local' / 'state'


def stable_id(row):
    value = (row['wwid'] or '').lower()
    if number := sysfs_wwn(value):
        return number
    if row['protocol'] == 'nvme' and re.fullmatch(
            r'(?:uuid\.[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|eui\.[a-f0-9]{32})', value):
        if value.split('.')[1].replace('-', '') not in {'0' * 32, 'f' * 32}:
            return value
    return None


def wwn_digest(wwn):
    return hashlib.sha256(('wwn:' + wwn).encode('ascii')).hexdigest()


def series_key(row):
    if stable := stable_id(row):
        key = ['wwid', stable, row['protocol'], row['model'], row['size_bytes']]
    elif row['binding'] and row['diskseq']:
        key = ['boot', row['binding']]
    else:
        return None
    return hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest()


def identity(row, counts):
    proof = row['binding']
    if not proof:
        return None, 'No verified native disk connection.'
    try:
        validate_binding(proof)
    except ValueError:
        return None, 'Invalid disk binding. Refresh Storage.'
    if any(proof[k] != row[k] for k in proof if k != 'boot_id'):
        return None, 'Disk binding changed. Refresh Storage.'
    stable = stable_id(row)
    if stable:
        if counts[stable] != 1:
            return None, 'Multiple disks share this WWID. History cannot be assigned safely.'
        reason = 'Unique WWID in this inventory, with matching protocol, model and size fields.'
    elif proof['diskseq']:
        reason = 'No recognized stable WWID. Match limited to this boot and kernel disk instance.'
    else:
        return None, 'No reliable WWID or disk sequence. The device name can be reused.'
    return series_key(row), reason


def valid(point, now):
    if (not isinstance(point, dict) or point.keys() - {'recorder', 'wwn_digest'} != FIELDS
            or ('wwn_digest' in point and (not isinstance(point['wwn_digest'], str)
                                          or not re.fullmatch('[a-f0-9]{64}', point['wwn_digest'])))
            or point.get('recorder', True) is not True):
        return False
    protocol = point['protocol']
    metrics = point['metrics']
    stamp = point['checked_at_us']
    if (not isinstance(point['identity'], str) or not re.fullmatch('[a-f0-9]{64}', point['identity'])
            or protocol not in ('ata', 'nvme') or not isinstance(point['device'], str)
            or not (ATA if protocol == 'ata' else NVME).fullmatch(point['device'])
            or not isinstance(point['state'], str) or point['state'] not in VERDICTS
            or type(stamp) is not int or not 0 < stamp <= min(now, MAX_REALTIME_US)
            or not isinstance(metrics, dict) or not metrics):
        return False
    bounds = METRIC_BOUNDS[protocol]
    return all(k in bounds and type(v) is int and bounds[k][0] <= v <= bounds[k][1]
               for k, v in metrics.items())


def valid_run(run, now):
    if not isinstance(run, dict) or run.keys() != {'at_us', 'outcomes', 'excluded'}:
        return False
    at, outcomes, excluded = run['at_us'], run['outcomes'], run['excluded']
    return (type(at) is int and 0 < at <= min(now, MAX_REALTIME_US)
            and isinstance(outcomes, dict) and type(excluded) is int and 0 <= excluded <= MAX_DISKS - len(outcomes)
            and all(re.fullmatch('[a-f0-9]{64}', key) and state in ('saved', 'skipped', 'unavailable', 'no_sample')
                    for key, state in outcomes.items()))


def read_points(directory, now):
    try:
        raw = read_private(directory, ARCHIVE, MAX_BYTES)
    except FileNotFoundError:
        return [], None
    data = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    if (not isinstance(data, dict) or data.keys() - {'last_run'} != {'version', 'rows'}
            or ('last_run' in data and not valid_run(data['last_run'], now))
            or type(data['version']) is not int or data['version'] != 1
            or not isinstance(data['rows'], list) or len(data['rows']) > MAX_ROWS):
        raise ValueError('Invalid disk archive')
    seen = set()
    points = []
    for point in data['rows']:
        if not valid(point, now):
            raise ValueError('Invalid measurement or clock')
        key = point['identity'], point['checked_at_us']
        if key in seen:
            raise ValueError('Duplicate disk time')
        seen.add(key)
        if now - key[1] <= RETENTION_US:
            points.append(point)
    run = data.get('last_run')
    if run and now - run['at_us'] > RETENTION_US:
        run = None
    return sorted(points, key=lambda p: p['checked_at_us']), run


def current(row, report, key, now):
    if not report:
        return None, None
    if report.get('state') in ('skipped', 'unavailable'):
        return None, 'Latest check ' + report['state'] + '.'
    point = {k: report.get(k) for k in FIELDS}
    point['identity'] = key
    if (not valid(point, now) or point['device'] != row['name'] or point['protocol'] != row['protocol']
            or now - point['checked_at_us'] > RETENTION_US):
        return None, 'No usable measurements. Check identity, timestamps and reported fields.'
    if wwn := sysfs_wwn((row['wwid'] or '').lower()):
        point['wwn_digest'] = wwn_digest(wwn)
    return point, ''


def merge_points(points, last_run, disks, now, recording):
    grouped = defaultdict(list)
    for point in points:
        grouped[point['identity']].append(point)
    additions, comparisons = [], []
    outcomes = {}
    for row, key, scope, point, issue, state in disks:
        series = grouped[key]
        fresh = False
        if point and series and point['checked_at_us'] <= series[-1]['checked_at_us']:
            if any(point[k] != series[-1][k] for k in FIELDS):
                point, issue = None, 'Out-of-order or conflicting check. Verify the system clock and retry.'
        elif point:
            if recording:
                point['recorder'] = True
            additions.append(point)
            series.append(point)
            fresh = True
        if recording and key:
            outcomes[key] = 'saved' if fresh else state if state in ('skipped', 'unavailable') else 'no_sample'
        comparisons.append((row, key, scope, point, issue, fresh))
    if recording:
        last_run = {'at_us': now, 'outcomes': outcomes, 'excluded': len(disks) - len(outcomes)}
    return grouped, additions, comparisons, last_run


def write_points(directory, points, additions, last_run):
    kept = sorted(points + additions, key=lambda p: p['checked_at_us'])[-MAX_ROWS:]
    grouped = defaultdict(list)
    for point in kept:
        grouped[point['identity']].append(point)
    if any(p not in grouped[p['identity']] for p in additions):
        raise ValueError('Reading outside archive capacity')
    data = {'version': 1, 'rows': kept}
    if last_run:
        data['last_run'] = last_run
    payload = json.dumps(data, separators=(',', ':')).encode()
    if len(payload) > MAX_BYTES:
        raise ValueError('Archive exceeds size limit')
    replace_private(directory, ARCHIVE, payload)
    return grouped


def history(source, checks, *, save=False, now_us=None, recording=False):
    """Preview or atomically merge checks. Never probe devices from the history view."""
    now = time.time_ns() // 1000 if now_us is None else now_us
    counts = Counter(stable_id(row) for row in source['rows'])
    disks = []
    for row in source['rows']:
        key, scope = identity(row, counts)
        report = checks.get(row['device'])
        point, issue = current(row, report, key, now) if key else (None, scope)
        disks.append((row, key, scope, point, issue, (report or {}).get('state')))
    has_checks = any(point for _, _, _, point, _, _ in disks)
    create = recording or (save and has_checks)
    directory = None
    try:
        try:
            directory = private_directory(state_base(), 'faultlens', create=create)
        except FileNotFoundError:
            if create:
                raise
            points, last_run = [], None
        else:
            if create:
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            points, last_run = read_points(directory, now)
        grouped, additions, comparisons, last_run = merge_points(points, last_run, disks, now, recording)
        count = len(additions)
        if recording or (save and additions):
            grouped = write_points(directory, points, additions, last_run)
            message = f'Saved locally | {count} new ' + ('reading' if count == 1 else 'readings')
        elif count:
            message = f'{count} unsaved | Select Save readings to keep all new measurements locally.'
        elif has_checks:
            message = 'No new readings to save.'
        elif last_run:
            message = 'Select Recording for the latest attempt and disk coverage.'
        elif any(row['binding'] for row in source['rows']):
            message = 'Run Check all disks for new readings.'
        else:
            message = 'No verified native disks in this inventory.'
    except (OSError, ValueError, KeyError, RecursionError):
        return {'rows': [], 'can_save': False, 'archive_error': True,
                'message': 'Disk history unavailable. Check file permissions, format, clock and other writers.'}
    finally:
        if directory is not None:
            os.close(directory)
    if recording:
        return {'last_run': last_run, 'count': count}
    rows = []
    for row, key, scope, point, issue, fresh in comparisons:
        series = grouped[key]
        outcome = last_run['outcomes'].get(key) if last_run else None
        recent = (not point and not issue and outcome == 'saved' and series and series[-1].get('recorder')
                  and now - series[-1]['checked_at_us'] <= GAP_US)
        item = assessment(row, scope, series, point, issue, fresh and not save, recorded=recent)
        item['recordable'] = key is not None
        item['outcome'] = outcome
        rows.append(item)
    rows.sort(key=lambda item: (PRIORITY.index(item['trend']), item['name']))
    return {'rows': rows, 'can_save': bool(count and not save), 'message': message, 'last_run': last_run, 'now_us': now}


ERRORS = {
    'Current_Pending_Sector': 'Pending sectors',
    'Offline_Uncorrectable': 'Offline uncorrectable sectors',
    'Reallocated_Sector_Ct': 'Reallocated sectors',
    'media_errors': 'Media errors',
    'critical_warning': 'Critical warning mask',
}
WEAR = {'percentage_used': 'Endurance used', 'available_spare': 'Available spare'}
CONTEXT = {'temperature': 'Temperature (°C)', 'num_err_log_entries': 'Error log entries',
           'unsafe_shutdowns': 'Unsafe shutdowns', 'available_spare_threshold': 'Spare threshold (%)'}
CUMULATIVE = {'media_errors', 'Reallocated_Sector_Ct', 'num_err_log_entries', 'unsafe_shutdowns', 'percentage_used'}
PRIORITY = ('Worsening', 'Earlier rise', 'Wear', 'Uncertain', 'Baseline', 'No rise', 'No history')


def stamp(value):
    from .investigation import utc
    return utc(value)[:19].replace('T', ' ')


def timestamp(point):
    return stamp(point['checked_at_us'])


def measurements(point):
    values = point['metrics']
    readings = ', '.join(f'{label} {values[k]}' + ('%' if k in WEAR else '')
                         for k, label in (ERRORS | WEAR | CONTEXT).items() if k in values)
    origin = 'Recorder' if point.get('recorder') else 'Manual'
    return f"{timestamp(point)} | {point['device']} | {origin} | {VERDICTS[point['state']]} | {readings}"


def compare(before, after):
    """Only compare adjacent observations. Missing fields never stand for zero."""
    old, new = before['metrics'], after['metrics']
    shared = old.keys() & new.keys()
    issues = []
    if reset := sorted(k for k in CUMULATIVE & shared if new[k] < old[k]):
        labels = ERRORS | WEAR | CONTEXT
        issues.append('Possible counter reset or identity change (' + ', '.join(labels[k] for k in reset) + ').')
        return [], [], issues
    if not shared.intersection(ERRORS | WEAR):
        issues.append('No comparable media, warning or wear measurements.')
    if (old.keys() ^ new.keys()).intersection(ERRORS | WEAR):
        issues.append('Some health fields are missing from one reading.')
    errors, wear = [], []
    for key, label in (ERRORS | WEAR).items():
        if key not in shared:
            continue
        a, b = old[key], new[key]
        if key == 'critical_warning':
            added = b & ~a
            if added:
                flags = [text for bit, text in enumerate(NVME_WARNINGS) if added & (1 << bit)]
                if added >> len(NVME_WARNINGS):
                    flags.append('Unknown critical warning bits.')
                errors.append(f'{label} 0x{a:02x} -> 0x{b:02x}. ' + ' '.join(flags))
        elif key in WEAR:
            if (b < a if key == 'available_spare' else b > a):
                wear.append(f'{label} {a}% -> {b}%')
        elif b > a:
            errors.append(f'{label} {a} -> {b} (+{b-a})')
    return errors, wear, issues


def assessment(row, scope, series, point, issue, unsaved, *, recorded=False):
    limits = [issue] if issue else []
    if row['protocol'] == 'nvme':
        limits.append('NVMe readings may cover several namespaces on one controller.')
    changes = []
    rises = []
    errors, wear, gaps = [], [], []
    for before, after in zip(series, series[1:]):
        errors, wear, gaps = compare(before, after)
        if errors:
            rises.append((after, errors[0]))
        if errors or wear or gaps:
            changes.append(f'{timestamp(before)} to {timestamp(after)} | ' + ' | '.join(errors + wear + gaps))
    if not series:
        trend = 'Uncertain' if issue else 'No history'
        reason = issue or 'No matching readings. Run a disk check.'
    elif not point and not recorded:
        limits.append('No current measurement. Run a new check before assessing present health.')
        trend, reason = 'Uncertain', (issue or 'No check in this snapshot.') + ' Saved readings only.'
        if rises:
            trend, reason = 'Earlier rise', 'Saved only | ' + rises[-1][1]
        elif wear:
            trend, reason = 'Wear', 'Saved only | ' + wear[0]
    elif len(series) == 1:
        trend, reason = 'Baseline', 'One reading. Check again later.'
    elif errors:
        trend, reason = 'Worsening', errors[0]
    elif wear:
        trend, reason = 'Wear', wear[0]
    elif gaps:
        trend, reason = 'Uncertain', gaps[0]
    elif rises:
        trend, reason = 'Earlier rise', rises[-1][1] + ' | No rise in last pair'
    else:
        trend, reason = 'No rise', 'No worsening in shared fields.'
        if series[-1]['state'] == 'warning':
            reason = 'Device reported a warning. ' + reason

    if recorded:
        reason = 'Recorded | ' + reason
        limits.append('Last recorder observation only. No live check was requested.')
    if rises or (series and series[-1]['state'] == 'warning'):
        advice = 'Verify backups and redundancy first. Check recent I/O errors for this disk and its mounts.'
    elif trend == 'Wear':
        advice = 'Compare spare capacity with its threshold and review endurance. Wear alone does not prove failure.'
    elif recorded:
        advice = 'Review the dated readings. Run a new check to confirm present health.'
    elif not point:
        advice = 'Review disk identity in Storage and run a fresh check on a supported disk.'
    else:
        advice = 'Review the device verdict and repeat the check later. Save readings before refreshing.'
    detail = {'Trend': trend + ' | ' + reason, 'Next check': advice}
    if series:
        latest = series[-1]
        source = 'Unsaved check' if unsaved else 'Saved check' if point else 'Historical only'
        if recorded:
            source = 'Recorder'
        detail['Last reading (UTC)'] = f"{timestamp(latest)} | {source} | {VERDICTS[latest['state']]}"
        if len(series) > 1:
            detail['Coverage (UTC)'] = f'{len(series)} readings from {timestamp(series[0])} to {timestamp(latest)}'
            detail['Last comparison (UTC)'] = f'{timestamp(series[-2])} to {timestamp(latest)}'
        if rises:
            detail['Error increases'] = (f'{len(rises)} of {len(series)-1} intervals show rising error counts '
                                         'or new warning bits. Latest increase at ' + timestamp(rises[-1][0]) + '.')
        if changes:
            detail['Recent changes and gaps (UTC)'] = changes[-5:][::-1]
        limits.extend(gaps)
        limits.append('Point samples only. No rise does not rule out existing errors or changes between checks.')
        if any(CONTEXT.keys() & p['metrics'].keys() for p in series):
            limits.append('Temperature, shutdown and error log counts alone cannot establish media damage.')
        if latest['state'] == 'unknown':
            limits.append('Latest SMART verdict unknown. Only reported measurements can be compared.')
    if series and row['filesystems']:
        detail['Current mounts'] = [m['target'] + (' (?)' if m['state'] != 'supported' else '')
                                    for m in row['filesystems']]
    detail['Disk match'] = scope
    detail['Limits'] = list(dict.fromkeys(limits)) or 'No comparable readings.'
    if series:
        detail['Latest readings (UTC, up to 12)'] = [measurements(p) for p in series[-12:][::-1]]
    return {'name': row['name'], 'trend': trend, 'reason': reason, 'detail': detail, 'series': series,
            'latest': timestamp(series[-1]) if series else ''}
