"""Daily disk checks and per-disk coverage of verified recorder measurements."""
from collections import Counter

from . import device_health, disk_history, disk_inventory
from .commands import CommandRunner
from .disk_history import GAP_US, stamp
from .recording_status import service_last_run, unit_properties, unit_state

TIMER = 'faultlens-disk-health.timer'
SERVICE = 'faultlens-disk-health.service'
OUTCOMES = {'saved': 'Saved', 'skipped': 'Skipped (power state)', 'unavailable': 'Read unavailable',
            'no_sample': 'No new verified measurements'}


def record(runner=None):
    """Called only by the explicit CLI command. Reuse the pinned, standby-aware reader."""
    try:
        source = disk_inventory.validate(disk_inventory.collect())
    except (OSError, ValueError, KeyError, RuntimeError):
        return {'state': 'unavailable', 'reason': 'Disk inventory unavailable. Refresh Storage and check access.'}
    counts = Counter(disk_history.stable_id(row) for row in source['rows'])
    checks = {}
    for row in source['rows']:
        key, _ = disk_history.identity(row, counts)
        if not key:
            continue
        try:
            report = device_health.collect(None, runner=runner, disk=row['binding'])
        except (OSError, ValueError, RuntimeError):
            report = device_health.unavailable('Disk read failed.')
        checks[row['device']] = report
    result = disk_history.history(source, checks, recording=True)
    if result.get('archive_error'):
        return {'state': 'unavailable', 'reason': result['message']}
    count = result['count']
    run = result['last_run']
    missed = len(checks) - count
    reason = (f"Disk readings saved: {count}. No new reading: {missed}. "
              f"Unsupported or unverified: {run['excluded']}.")
    if source['state'] != 'available':
        reason += ' Inventory incomplete.'
    if not count:
        reason += ' Check smartctl, disk access and power state in Storage.'
    return {'state': 'recorded' if count else 'unavailable', 'disks_recorded': count,
            'disks_missed': missed, 'disks_excluded': run['excluded'], 'inventory': source['state'],
            'reason': reason}


def disk_coverage(row, now):
    """A manual save or a successful check on a different disk cannot fill a gap."""
    stamps = [p['checked_at_us'] for p in row['series'] if p.get('recorder')]
    gaps = [(a, b) for a, b in zip(stamps, stamps[1:]) if b - a > GAP_US]
    stale = bool(stamps and now - stamps[-1] > GAP_US)
    if stale:
        gaps.append((stamps[-1], now))
    outcome = row['outcome']
    if not row['recordable']:
        status = 'Excluded'
    elif not stamps:
        status = 'No samples'
    elif stale:
        status = 'Stale'
    elif outcome and outcome != 'saved':
        status = 'Missed'
    elif gaps:
        status = 'Past gap'
    else:
        status = 'Recent'
    notes = []
    if outcome:
        notes.append('Last recorder attempt | ' + OUTCOMES[outcome])
    if stamps:
        notes.append(f'{len(stamps)} recorder readings | Latest {stamp(stamps[-1])} UTC')
        if gaps:
            label = 'gap' if len(gaps) == 1 else 'gaps'
            notes.append(f'{len(gaps)} {label} over 30 hours. Changes within a gap cannot be timed precisely.')
            notes.extend(f'{stamp(a)} to {stamp(b)} UTC' for a, b in reversed(gaps[-5:]))
        else:
            notes.append('No gap over 30 hours since the first retained recorder reading.')
    elif row['recordable']:
        notes.append('No retained recorder reading for this disk identity. Earlier coverage is unknown.')
    else:
        notes.append(row['detail']['Disk match'])
    return {'status': status, 'gaps': len(gaps), 'notes': notes, 'latest': stamps[-1] if stamps else None}


def view(source, checks, *, save=False, runner=None):
    """Read user-unit status separately from the archive and current device verdicts."""
    result = disk_history.history(source, checks, save=save)
    reply = (runner or CommandRunner()).read_disk_recorder_state()
    units = unit_properties(reply, {TIMER, SERVICE})
    timer = unit_state(units.get(TIMER, {}))
    service = service_last_run(units.get(SERVICE, {}))
    summary = ['Timer ' + timer['state']]
    fields = {'User timer now': timer['state'], 'Timer enablement': timer.get('unit_file_state') or 'Unknown',
              'Last systemd service result': service or 'Unknown'}
    if service and service != 'Succeeded':
        summary.append(service)
    run = result.get('last_run')
    if run:
        saved = sum(state == 'saved' for state in run['outcomes'].values())
        fields['Last recorder attempt (UTC)'] = (f"{stamp(run['at_us'])} | {saved} of {len(run['outcomes'])} "
                                                 f"eligible disks saved | {run['excluded']} excluded")
    lines = []
    gaps = missing = 0
    latest = None
    for row in result['rows']:
        coverage = disk_coverage(row, result['now_us'])
        row['recording'] = coverage['status']
        row['detail']['Recording coverage'] = coverage['notes']
        if not row['recordable']:
            continue
        gaps += coverage['gaps']
        if coverage['latest'] is not None:
            latest = max(latest or 0, coverage['latest'])
        if not coverage['latest'] or row['outcome'] in ('skipped', 'unavailable', 'no_sample'):
            missing += 1
        label = f"{row['name']} | {row['recording']}"
        if row['outcome']:
            label += ' | ' + OUTCOMES[row['outcome']]
        if coverage['gaps']:
            label += f" | Gaps: {coverage['gaps']}"
        lines.append(label)
    if result.get('archive_error'):
        summary.append('Coverage unknown')
        fields['Archive'] = result['message']
    elif not lines:
        summary.append('No eligible disks')
    else:
        summary.append(f'Gaps: {gaps}' if latest else 'No recorder readings')
        if missing:
            summary.append(f'{missing} missing')
        if latest:
            summary.append('Latest ' + stamp(latest) + ' UTC')
        fields['Current disks'] = lines
    fields['Coverage limits'] = (
        'Daily while the user manager runs. Recorder includes direct CLI runs. Manual TUI saves do not fill gaps. '
        'Each gap spans over 30 hours between readings or since the last reading for one disk. '
        'Coverage before the first retained reading is unknown.')
    fields['Next check'] = 'Open a disk for dated gaps. Check smartctl access and disk power state.'
    if timer['state'] == 'Disabled':
        fields['Optional daily recording'] = 'systemctl --user enable --now ' + TIMER
    elif timer['state'] == 'Unavailable':
        fields['Timer access'] = 'Check the user manager for this account. Timer state could not be established.'
    result.update(summary=' | '.join(summary), recording_detail=fields)
    return result
