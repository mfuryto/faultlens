"""Show the recorder's current state and the selected inquiry's archive gaps."""
import re

from .docker_network_watch import MEANING, load_notes
from .journal import CLOCK_MAPPING_TOLERANCE_US

TIMER = 'faultlens-docker-network.timer'
SERVICE = 'faultlens-docker-network.service'
WATCH = 'faultlens-docker-network-watch.service'
GAP_US = 180_000_000
MAX_GAPS = 12
PROPERTIES = {'Id', 'LoadState', 'ActiveState', 'UnitFileState', 'Result', 'ExecMainStartTimestampMonotonic'}
UNIT_STATES = {'active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading', 'maintenance', 'refreshing'}


def unit_properties(result):
    if result.state != 'completed' or result.returncode not in {0, 1, 4} or len(result.stdout) > 4096:
        return {}
    units = {}
    for block in re.split(r'\n\s*\n', result.stdout.strip()):
        fields = {}
        for line in block.splitlines():
            key, separator, value = line.partition('=')
            if not separator or key not in PROPERTIES or key in fields or not re.fullmatch(r'[A-Za-z0-9_.-]{0,64}', value):
                return {}
            fields[key] = value
        identity = fields.get('Id')
        if identity not in {TIMER, SERVICE, WATCH} or identity in units or fields.get('ActiveState') not in UNIT_STATES:
            return {}
        units[identity] = fields
    return units


def unit_state(unit):
    active, load, setting = (unit.get(key) for key in ('ActiveState', 'LoadState', 'UnitFileState'))
    if load == 'not-found':
        state = 'Not installed'
    elif load == 'masked' or setting in {'masked', 'masked-runtime'}:
        state = 'Masked'
    elif load != 'loaded':
        state = 'Unavailable'
    elif active == 'active':
        state = 'Active'
    elif active == 'failed':
        state = 'Failed'
    elif active == 'inactive' and setting in {'disabled', 'enabled', 'enabled-runtime'}:
        state = 'Disabled' if setting == 'disabled' else 'Enabled, inactive'
    else:
        state = active.capitalize()
    result = {'state': state}
    if setting:
        result['unit_file_state'] = setting
    return result


def recorder_states(runner):
    reader = getattr(runner, 'read_docker_recorder_state', None)
    units = unit_properties(reader()) if reader else {}
    timer, watcher = (unit_state(units.get(unit, {})) for unit in (TIMER, WATCH))
    service = units.get(SERVICE, {})
    if service.get('LoadState') == 'loaded':
        if service['ActiveState'] in {'active', 'activating', 'deactivating'}:
            timer['last_run'] = 'In progress'
        elif service.get('Result') not in {None, '', 'success'}:
            timer['last_run'] = f"Failed ({service['Result']})"
        elif service.get('Result') == 'success' and re.fullmatch(r'[1-9][0-9]{0,19}',
                                                                service.get('ExecMainStartTimestampMonotonic', '')):
            timer['last_run'] = 'Succeeded'
    return timer, watcher


def selected_window(report):
    window = report['requested_window']
    since, until = (window[key] for key in ('since_realtime_us', 'until_realtime_us'))
    if since is not None and until is not None:
        return since, until, 'Requested investigation period'
    journal = [row['reference']['realtime_us'] for child in report['investigations']
               for row in child['journal_records']]
    if journal:
        return min(journal), max(journal), 'Retained journal span in the selected boot'
    return None, None, 'No retained journal span for the selected boot'


def recording_gaps(samples, since, until, archive_state):
    gaps = []

    def add(start, end, reason):
        clipped = max(since, start), min(until, end)
        if clipped[0] < clipped[1] or (clipped[0] == clipped[1] and since == until):
            gaps.append({'since_realtime_us': clipped[0], 'until_realtime_us': clipped[1], 'reason': reason})

    if not samples:
        add(since, until, 'No retained observations for this scope' if archive_state == 'Available' else 'Archive unavailable')
        return gaps
    first, last = samples[0].observed_us, samples[-1].observed_us
    if since < first:
        add(since, first, 'Before the first retained observation')
    for previous, following in zip(samples, samples[1:]):
        elapsed = following.observed_us - previous.observed_us
        if previous.boot != following.boot:
            reason = 'Boot boundary'
        elif abs(elapsed - (following.monotonic_us - previous.monotonic_us)) > CLOCK_MAPPING_TOLERANCE_US:
            reason = 'Clock discontinuity'
        elif elapsed > GAP_US:
            reason = 'More than three minutes between observations'
        else:
            continue
        add(previous.observed_us, following.observed_us, reason)
    if until > last:
        add(last, until, 'After the last retained observation')
    return gaps


def event_coverage(notes, boot, since, until, now_us):
    captures = [row for row in notes if row['status'] in {'captured', 'recovered'}]
    result = {'latest_capture': max(captures, key=lambda row: row['realtime_us'], default=None)}
    if since is None:
        return result
    scoped = [row for row in notes if boot is None or row['boot_id'] == boot]
    recovered = {(row['boot_id'], tuple(row['event'])) for row in scoped if row['status'] == 'recovered' and row.get('event')}
    replay = [row for row in scoped if row['status'] in {'replay_covered', 'replay_checked', 'replay_gap'}]
    issues = []
    for index, row in enumerate(scoped):
        stamp, status = row['realtime_us'], row['status']
        if status in {'missing_ip', 'capture_failed', 'replay_missing_ip'} and since <= stamp <= until:
            if (row['boot_id'], tuple(row.get('event', ()))) not in recovered:
                issues.append(row)
        elif status == 'replay_gap' and stamp <= until and row['until_realtime_us'] >= since:
            issues.append({**row, 'realtime_us': max(stamp, since), 'until_realtime_us': min(until, row['until_realtime_us'])})
        elif status in {'interrupted', 'stopped'}:
            resume = next((note['realtime_us'] for note in scoped[index+1:] if note['status'] == 'opened'), now_us)
            if any(item['boot_id'] == row['boot_id'] and item['realtime_us'] <= stamp <= resume <= item['until_realtime_us']
                   for item in replay):
                continue
            start, end = max(stamp, since), min(resume, until)
            if start < end or since <= stamp <= until:
                issues.append({**row, 'realtime_us': start, 'until_realtime_us': max(start, end)})
    issues.sort(key=lambda row: row['realtime_us'])
    return {**result, 'recovered_in_window': sum(row['status'] == 'recovered' and since <= row['realtime_us'] <= until
                                                for row in scoped),
            'issue_count': len(issues), 'issues': issues[-MAX_GAPS:]}


def collect(runner, report, samples, archive, *, now_us):
    timer, watcher = recorder_states(runner)
    oldest_first = sorted(samples, key=lambda sample: sample.observed_us)
    latest = oldest_first[-1] if oldest_first else None
    boot = report['boot_filter']['resolved']
    scoped = [sample for sample in oldest_first if boot is None or sample.boot == boot]
    since, until, window = selected_window(report)
    gaps, count = [], None
    if since is not None:
        gaps = recording_gaps(scoped, since, until, archive['state'])
        count = sum(since <= sample.observed_us <= until for sample in scoped)
    notes, note_state = load_notes()
    events = event_coverage(notes, boot, since, until, now_us)
    result = {'timer': timer, 'watcher': {**watcher, 'history_state': note_state, **events},
              'archive': archive, 'window_basis': window, 'boot_id': boot,
              'since_realtime_us': since, 'until_realtime_us': until, 'observations_in_window': count,
              'gap_count': len(gaps), 'gaps': gaps[-MAX_GAPS:]}
    if latest:
        result['latest_capture'] = latest.reference
    if timer['state'] == 'Active':
        if latest is None:
            result['freshness'] = 'No successful observation saved yet.'
        elif now_us - latest.observed_us > GAP_US:
            result['freshness'] = 'The latest saved observation is more than three minutes old.'
        elif now_us < latest.observed_us:
            result['freshness'] = 'The latest observation is ahead of the current wall clock.'
    return result


def detail(report):
    from .investigation import utc

    fields = {'User timer now': report['timer']['state']}
    if setting := report['timer'].get('unit_file_state'):
        fields['Timer enablement'] = setting
    if run := report['timer'].get('last_run'):
        fields['Latest recorder run reported by systemd'] = run
    if watcher := report.get('watcher'):
        fields['User event watcher now'] = watcher['state']
        if capture := watcher.get('latest_capture'):
            fields['Latest event with a saved observation'] = utc(capture['realtime_us'])
        elif watcher['state'] == 'Active':
            fields['Latest event with a saved observation'] = 'None available'
        if watcher['history_state'] == 'Unavailable':
            fields['Event recording history'] = 'The local watcher history could not be read.'
        if recovered := watcher.get('recovered_in_window'):
            fields['Recovered events with confirmed IP evidence'] = recovered
        if watcher.get('issues'):
            rows = []
            for issue in watcher['issues']:
                stamp = utc(issue['realtime_us'])
                end = issue.get('until_realtime_us')
                interval = f'{stamp} to {utc(end)}' if end is not None else stamp
                rows.append(f"{interval} | {MEANING[issue['status']]}")
            if watcher['issue_count'] > len(rows):
                rows.insert(0, f"Showing the latest {len(rows)} of {watcher['issue_count']} event recording gaps.")
            fields['Event recording gaps'] = rows
    latest = report.get('latest_capture')
    fields['Latest saved observation'] = utc(latest['realtime_us']) if latest else 'None available'
    if freshness := report.get('freshness'):
        fields['Recording freshness'] = freshness
    if reason := report['archive'].get('reason'):
        fields['Archive'] = reason
    fields['Selected recording window'] = report['window_basis']
    if report['since_realtime_us'] is not None:
        fields['Selected recording window'] += f" | {utc(report['since_realtime_us'])} to {utc(report['until_realtime_us'])}"
        fields['Observations in selected window'] = report['observations_in_window']
        fields['Recording gaps'] = [
            f"{utc(row['since_realtime_us'])} to {utc(row['until_realtime_us'])} | {row['reason']}"
            for row in report['gaps']] or ['No gap flagged by the recording cadence check.']
        if report['gap_count'] > len(report['gaps']):
            fields['Recording gaps'].insert(0, f"Showing the latest {len(report['gaps'])} of {report['gap_count']} gaps.")
    return fields
