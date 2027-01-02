"""Report RAID identity recorder state and gaps within the selected inquiry."""
from bisect import bisect_right
from collections import defaultdict

from .investigation import utc
from .journal import CLOCK_MAPPING_TOLERANCE_US
from .recording_status import selected_window, service_last_run, unit_properties, unit_state

TIMER = 'faultlens-raid-identity.timer'
SERVICE = 'faultlens-raid-identity.service'
GAP_US = 20 * 60 * 1_000_000
MEMBER_EDGE_US = 5 * 60 * 1_000_000
MAX_GAPS = 12
SCOPE = ('The optional user timer schedules a capture every 15 minutes while its user manager is running. '
         'The gap check uses saved identities, including manual captures. '
         'Saved observations do not establish continuous membership or complete disk coverage.')


def recording_gaps(observations, since, until, archive_state):
    gaps = []

    def add(start, end, reason, **fields):
        start, end = max(since, start), min(until, end)
        if start < end or start == end == since == until:
            gaps.append({'since_realtime_us': start, 'until_realtime_us': end, 'reason': reason, **fields})

    if not observations:
        reason = 'Identity archive unavailable' if archive_state == 'unavailable' else 'No saved identities for this boot scope'
        add(since, until, reason)
        return gaps
    first, last = observations[0]['realtime_us'], observations[-1]['realtime_us']
    if since < first:
        add(since, first, 'Before the first retained identity observation')
    for previous, following in zip(observations, observations[1:]):
        start, end = previous['realtime_us'], following['realtime_us']
        if previous['boot_id'] != following['boot_id']:
            reason = 'Boot boundary'
        elif abs(end - start - (following['monotonic_us'] - previous['monotonic_us'])) > CLOCK_MAPPING_TOLERANCE_US:
            reason = 'Clock discontinuity'
        elif end - start > GAP_US:
            reason = 'More than 20 minutes between saved identities'
        else:
            continue
        add(start, end, reason)
    if until - last > GAP_US:
        add(last, until, 'No identity observation after the last save')

    per_boot, per_member = defaultdict(list), defaultdict(list)
    for row in observations:
        boot, array, member, stamp = (row[key] for key in ('boot_id', 'array', 'member', 'realtime_us'))
        per_boot[boot].append(stamp)
        per_member[boot, array, member].append(stamp)
    for (boot, array, member), stamps in per_member.items():
        boot_stamps = per_boot[boot]
        for start, end in zip(stamps, stamps[1:]):
            if end - start <= GAP_US:
                continue
            index = bisect_right(boot_stamps, start + MEMBER_EDGE_US)
            if index < len(boot_stamps) and boot_stamps[index] < end - MEMBER_EDGE_US:
                add(start, end, 'No saved identity for this member while other identities were recorded',
                    boot_id=boot, array=array, member=member)
    return sorted(gaps, key=lambda row: (row['since_realtime_us'], row['until_realtime_us']))


def member_recording_gap(observations, reference, archive_state, *, stopped_at=None):
    """Assess the exact member and boot, independently of the capped overview."""
    stamp, mono = reference['realtime_us'], reference['monotonic_us']
    eligible = [row for row in observations if stopped_at is None or row['monotonic_us'] > stopped_at]
    aligned = [row for row in eligible if abs(row['realtime_us'] - stamp
               - (row['monotonic_us'] - mono)) <= CLOCK_MAPPING_TOLERANCE_US]
    previous = max((row for row in aligned if row['monotonic_us'] < mono),
                   key=lambda row: row['monotonic_us'], default=None)
    following = min((row for row in aligned if row['monotonic_us'] >= mono),
                    key=lambda row: row['monotonic_us'], default=None)
    if not aligned:
        if archive_state == 'unavailable':
            reason = 'The identity archive could not be read.'
        elif eligible:
            reason = 'Saved identity observations could not be aligned with the event clock.'
        elif stopped_at is not None:
            reason = 'No identity was saved for this member after the recorded array stop.'
        else:
            reason = 'No identity was saved for this member in the event boot.'
    elif previous is None:
        reason = 'No usable saved binding precedes the event for this member in its boot.'
    elif mono - previous['monotonic_us'] <= GAP_US:
        return None
    elif following is None:
        reason = 'More than 20 minutes elapsed before the event since the last saved binding for this member.'
    else:
        reason = 'The event falls in a gap with more than 20 minutes since the preceding saved binding for this member.'
    return {'source': 'identity_archive', 'reason': reason,
            'nearby_saves_us': [row['realtime_us'] for row in (previous, following) if row is not None],
            'effect': 'Recording coverage limits identification of the disk present at the member event.'}


def collect(runner, report, rows, archive, *, now_us):
    reader = getattr(runner, 'read_raid_recorder_state', None)
    units = unit_properties(reader(), {TIMER, SERVICE}) if reader else {}
    timer = unit_state(units.get(TIMER, {}))
    if last_run := service_last_run(units.get(SERVICE, {})):
        timer['last_run'] = last_run

    observations = sorted(rows, key=lambda row: row['realtime_us'])
    latest = observations[-1] if observations else None
    boot = report['boot_filter']['resolved']
    if report.get('selection_state') == 'unavailable':
        since, until, basis = None, None, 'Requested boot could not be resolved'
    else:
        since, until, basis = selected_window(report)
    scoped = [row for row in observations if boot is None or row['boot_id'] == boot]
    gaps = recording_gaps(scoped, since, until, archive['state']) if since is not None else []
    count = sum(since <= row['realtime_us'] <= until for row in scoped) if since is not None else None
    result = {'timer': timer, 'archive': archive, 'scope': SCOPE, 'window_basis': basis,
              'boot_id': boot, 'since_realtime_us': since, 'until_realtime_us': until,
              'observations_in_window': count, 'gap_count': len(gaps), 'gaps': gaps[-MAX_GAPS:]}
    if latest:
        result['latest_capture'] = {key: latest[key] for key in ('boot_id', 'realtime_us')}
    if timer['state'] == 'Active':
        if latest is None:
            result['freshness'] = 'No successful member observation is available.'
        elif now_us < latest['realtime_us']:
            result['freshness'] = 'The latest saved identity is ahead of the current wall clock.'
        elif now_us - latest['realtime_us'] > GAP_US:
            result['freshness'] = 'The latest saved identity is more than 20 minutes old.'
    return result


def detail(report):
    latest = report.get('latest_capture')
    fields = {'User timer now': report['timer']['state'],
              'Latest saved identity': utc(latest['realtime_us']) if latest else 'None available',
              'Selected recording window': report['window_basis']}
    if enabled := report['timer'].get('unit_file_state'):
        fields['Timer enablement'] = enabled
    if last_run := report['timer'].get('last_run'):
        fields['Latest recorder run reported by systemd'] = last_run
    if freshness := report.get('freshness'):
        fields['Recording freshness'] = freshness
    if report['since_realtime_us'] is not None:
        fields['Selected recording window'] += f" | {utc(report['since_realtime_us'])} to {utc(report['until_realtime_us'])}"
        fields['Identity observations in selected window'] = report['observations_in_window']
        fields['Recording gaps'] = [
            f"{utc(row['since_realtime_us'])} to {utc(row['until_realtime_us'])} | "
            + (f"{row['array']} / {row['member']} | " if 'member' in row else '') + row['reason']
            for row in report['gaps']] or ['No gap flagged by the recorded observation times.']
        if report['gap_count'] > len(report['gaps']):
            fields['Recording gaps'].insert(0, f"Showing the latest {len(report['gaps'])} of {report['gap_count']} gaps.")
    fields['Archive'] = report['archive']['reason']
    fields['Evidence limits'] = report['scope']
    return fields
