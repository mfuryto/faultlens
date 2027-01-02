"""Compare saved disk checks strictly before a retained Linux md member disable."""
import os

from . import disk_history
from .local_storage import private_directory
from .raid_identity import ATA_DISK, NVME_DISK

LOOKBACK_US = 7 * 86400 * 1_000_000
SCOPE = ('Up to seven days of saved Storage checks before each member disable, including earlier boots '
         'and times outside the selected journal window. No live disk check. Readings cannot establish cause.')


def load(now_us):
    try:
        directory = private_directory(disk_history.state_base(), 'faultlens')
        try:
            points, _ = disk_history.read_points(directory, now_us)
        finally:
            os.close(directory)
    except FileNotFoundError:
        points = []
    except (OSError, ValueError, KeyError, RecursionError):
        return [], 'Disk history could not be validated. Check archive permissions, format and clock.'
    return points, '' if points else 'No saved Storage measurements are available for this account.'


def match(event, points):
    identity = event['historical_identity']
    archive = event['archived_identity']
    if 'Uncertain' in (identity['status'], archive['status']):
        return [], 'Uncertain', 'Conflicting or interrupted identity evidence. Measurements left unassigned.'
    journal = identity['identifiers']
    saved = archive['event_observation'] or {}
    ids = saved.get('identifiers', {})
    wwn = journal.get('wwn') or ids.get('wwn')
    key = saved.get('storage_key')
    serial_match = (journal.get('serial') and journal['serial'] == ids.get('serial')
                    and journal.get('model') and journal['model'] == ids.get('model'))
    if journal and not journal.get('wwn') and not serial_match:
        return [], 'Uncertain', 'The journal serial lacks a matching saved serial and model for this member.'
    if journal.get('wwn') and not ids.get('wwn') and not serial_match:
        key = None
    if not wwn and not key:
        return [], 'Unknown', 'No verified link from this member to a Storage series. Disk names can be reused.'
    token = disk_history.wwn_digest(wwn) if wwn else None
    keys = {p['identity'] for p in points if token and p.get('wwn_digest') == token}
    if key:
        keys.add(key)
    if len(keys) > 1:
        return [], 'Uncertain', 'Different Storage identities match the same WWN. Measurements left unassigned.'
    matched = [p for p in points if p['identity'] in keys]
    if not matched:
        return [], 'Unknown', 'No matching pre-disable readings. Older samples may lack a verifiable identity link.'
    member = event['historical_health']['member']
    expected = 'ata' if ATA_DISK.fullmatch(member) else 'nvme' if NVME_DISK.fullmatch(member) else None
    if any(p['protocol'] != expected or (token and p.get('wwn_digest', token) != token) for p in matched):
        return [], 'Uncertain', 'The disk protocol or saved identifiers disagree with the member.'
    if journal.get('wwn') and (ids.get('wwn') == wwn or any(p.get('wwn_digest') == token for p in matched)):
        return matched, 'Supported', 'The journal WWN matches the saved disk series.'
    return matched, 'Possible', 'A preceding same-boot RAID binding links the disk. Membership between observations is uncertain.'


def assess(event, points, problem):
    member = event['historical_health']['member']
    disable = event['disk_link']['member_disables'][0] if event['event'] == 'recovery_started' else event['raid_report']
    cutoff = disable['reference']['realtime_us']
    result = {'member': member, 'disabled_at_us': cutoff, 'since_us': max(0, cutoff - LOOKBACK_US),
              'trend': 'Unknown', 'confidence': 'Unknown', 'samples': [], 'count': 0, 'limits': []}
    if problem:
        return {**result, 'reason': problem}
    earlier = [p for p in points if result['since_us'] <= p['checked_at_us'] < cutoff]
    if not earlier:
        return {**result, 'reason': 'No saved readings in the seven days strictly before the member disable.'}
    series, confidence, link = match(event, earlier)
    if not series:
        return {**result, 'confidence': confidence, 'reason': link}

    limits = result['limits']
    result.update(count=len(series), match=link, confidence=confidence)
    if any(gap['source'] == 'identity_archive' for gap in event['coverage_gaps']):
        limits.append('A gap in member identity recording weakens the disk link.')
    stale = cutoff - series[-1]['checked_at_us'] > disk_history.GAP_US
    if stale:
        limits.append('The last reading was more than 30 hours before the disable.')
    rise = wear = None
    increases = gaps = 0
    for before, after in zip(series, series[1:]):
        if after['checked_at_us'] - before['checked_at_us'] > disk_history.GAP_US:
            gaps += 1
        errors, changes, issues = disk_history.compare(before, after)
        if errors:
            rise = before, after, errors
            increases += 1
        if changes:
            wear = before, after, changes
        for issue in issues:
            if issue not in limits:
                limits.append(issue)
    if gaps:
        limits.append(f'Intervals over 30 hours between measurements: {gaps}. Timing within them is unknown.')
    result['rising_intervals'] = increases
    evidence = series[-2:]
    if change := rise or wear:
        before, after, reasons = change
        evidence = [before, after, *[p for p in evidence if p not in (before, after)]]
        trend = 'Wear' if not rise else 'Worsening' if after is series[-1] and not stale else 'Earlier rise'
        result.update(trend=trend, reason=' | '.join(reasons),
                      change_from_us=before['checked_at_us'], change_to_us=after['checked_at_us'])
        if not rise:
            limits.append('Wear alone does not establish media failure.')
    elif len(series) < 2:
        result['reason'] = 'Only one matching measurement. A change needs two readings.'
    elif limits:
        result['reason'] = 'Incomplete comparisons cannot establish whether the disk deteriorated.'
    else:
        result.update(trend='No rise', reason='No worsening in the compared fields. Existing faults can still be present.')
    if series[-1]['protocol'] == 'nvme':
        limits.append('NVMe measurements may cover other namespaces on the same controller.')
    if any(p['state'] == 'unknown' for p in evidence):
        limits.append('A SMART verdict is missing. Only reported measurements were compared.')
    if result['trend'] == 'Unknown' or limits:
        result['confidence'] = 'Uncertain'
    result['samples'] = [{k: p[k] for k in ('device', 'protocol', 'checked_at_us', 'metrics', 'state', 'recorder')
                          if k in p} for p in evidence]
    return result


def attach(events, now_us):
    eligible = [event for event in events if event['historical_health']['member']]
    if not eligible:
        return None
    points, problem = load(now_us)
    for event in eligible:
        event['pre_failure_health'] = assess(event, points, problem)
    return problem or SCOPE


def summary(trend):
    if trend['trend'] == 'Unknown':
        return 'Uncertain | ' + trend['reason']
    return f"{trend['trend']} | {trend['confidence']} | {trend['reason']}"


def detail(trend):
    fields = {'Before member loss': summary(trend)}
    if trend['trend'] in {'Worsening', 'Earlier rise'}:
        fields['First check'] = ('Verify backups and redundancy. Compare the change with I/O errors. '
                                 'A rise cannot prove the cause.')
    if trend.get('match'):
        fields['Disk match'] = trend['match']
    if trend['count']:
        fields['Compared readings'] = (f"{trend['count']} in the seven days before {trend['member']} was disabled "
                                       f"at {disk_history.stamp(trend['disabled_at_us'])} UTC.")
    if trend.get('rising_intervals'):
        fields['Error increases'] = (f"{trend['rising_intervals']} of {trend['count'] - 1} intervals "
                                     'show rising errors or new warning bits.')
    if 'change_from_us' in trend:
        fields['Observed change (UTC)'] = (disk_history.stamp(trend['change_from_us']) + ' to '
                                           + disk_history.stamp(trend['change_to_us']))
    if trend['limits']:
        fields['Measurement limits'] = trend['limits']
    if trend['samples']:
        fields['Selected Storage readings (UTC)'] = [disk_history.measurements(p) for p in trend['samples']]
    return fields
