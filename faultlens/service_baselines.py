"""Same-boot rates of retained manager reports for services with incident evidence."""

from collections import defaultdict

from .journal import CLOCK_MAPPING_TOLERANCE_US, JOURNAL_DROPPED, JOURNAL_MISSED, SERVICE_LIFECYCLE
from .recorded_baselines import comparison, summarize

WINDOW_US = 120_000_000
MIN_WINDOWS = 3
MAX_WINDOWS = 6
MAX_SERVICES = 8
METRICS = (
    ('failed', 'failure reports', 0, 'Open the original service failure and check the job result and invocation.'),
    ('restart', 'restart schedules', 1, 'Check Restart policy and surrounding service messages for repeated exits.'),
)
LIMIT = ('Counts describe retained system manager reports for the same unit and boot. '
         'Silent periods can reflect incomplete journal visibility. An automatic restart schedule is an intent; '
         'service availability and cause remain unverified.')


def lifecycle(records):
    groups = defaultdict(list)
    seen = set()
    for row in records:
        meta = row['metadata']
        fields = row.get('unit_metadata', {})
        unit = fields.get('UNIT', '')
        kind = SERVICE_LIFECYCLE.get(meta['message_id'])
        invalid = row.get('rejected_unit_metadata', ())
        if ((meta['pid'], meta['uid'], meta['comm']) != ('1', '0', 'systemd') or not unit.endswith('.service')
                or kind is None or 'JOB_RESULT' in invalid or (kind == 'failed' and fields.get('JOB_RESULT') == 'done')
                or (kind == 'started' and fields.get('JOB_RESULT', 'done') != 'done')):
            continue
        ref = row['reference']
        cursor = ref.get('cursor_sha256')
        if cursor:
            key = (ref['boot_id'], cursor)
            if key in seen:
                continue
            seen.add(key)
        groups[(ref['boot_id'], unit)].append((kind, row))
    return groups


def eligible(source, child):
    coverage = child.get('global_query_coverage', {}).get('systemd_events', {})
    return (source and source['state'] == 'available' and coverage.get('state') == 'available'
            and not source['record_limit_reached'] and not coverage.get('record_limit_reached')
            and not source['unsupported_messages_in_response'])


def compare_unit(unit, events, anchor, loss, since):
    ref = anchor['reference']
    end = ref['realtime_us'] + 1
    offset = ref['realtime_us'] - ref['monotonic_us']
    known_since = min(row['reference']['realtime_us'] for _, row in events)
    start = max(since or 0, known_since, offset, end - (MAX_WINDOWS + 1) * WINDOW_US)
    windows = (end - start) // WINDOW_US
    if windows <= MIN_WINDOWS:
        return [], 'Too little observed unit history'
    start = end - windows * WINDOW_US
    if any(start <= stamp < end for stamp in loss):
        return [], 'Journal loss reported in the comparison period'
    counts = [defaultdict(int) for _ in range(windows)]
    incident_records = defaultdict(list)
    for kind, row in events:
        stamp = row['reference']['realtime_us']
        if not start <= stamp < end:
            continue
        row_offset = stamp - row['reference']['monotonic_us']
        if abs(row_offset - offset) > CLOCK_MAPPING_TOLERANCE_US:
            return [], 'Journal clock mapping changed'
        if kind in {'failed', 'restart'} and not row['reference'].get('cursor_sha256'):
            return [], 'Lifecycle reports lack a stable journal cursor'
        bucket = (stamp - start) // WINDOW_US
        counts[bucket][kind] += 1
        if bucket == windows - 1:
            incident_records[kind].append(row)
    results = []
    for kind, name, priority, check in METRICS:
        row = comparison(f'{unit} / {name}', 'per 2 min', 1, 'higher', priority, check,
                         counts[-1][kind], [(None, bucket[kind]) for bucket in counts[:-1]],
                         minimum=MIN_WINDOWS, identity_limit='Same unit and boot. Counts are limited to retained reports.')
        if row:
            row['window_us'] = [end - WINDOW_US, end - 1]
            row['reference_windows'] = [bucket[kind] for bucket in counts[:-1]]
            row['records'] = incident_records[kind][-8:]
            results.append(row)
    return results, f'{windows - 1} earlier windows compared'


def build(child, since=None):
    source = next((item for item in child.get('event_search', {}).get('queries', ())
                   if item['query'] == 'systemd_events'), None)
    tail = child.get('journal_records', ())
    targeted = (source or {}).get('records', ())
    known = lifecycle([*tail, *targeted])
    candidates = []
    for (boot, unit), events in known.items():
        incident = [row for kind, row in events if kind in {'failed', 'restart'}]
        if incident:
            anchor = max(incident, key=lambda row: row['reference']['realtime_us'])
            candidates.append((boot, unit, anchor))
    if not candidates:
        return None
    if not eligible(source, child):
        return summarize([], 'Targeted systemd journal coverage is unavailable, capped or incomplete.',
                         'Check the systemd event search and select a readable, shorter period if it hit a limit.', LIMIT)
    groups = lifecycle(targeted)
    loss = [row['reference']['realtime_us'] for row in tail if row['metadata']['transport'] == 'driver'
            and row['metadata']['message_id'] in {JOURNAL_DROPPED, JOURNAL_MISSED}]
    results, coverage = [], []
    compared = 0
    candidates.sort(key=lambda item: (-item[2]['reference']['realtime_us'], item[1], item[0]))
    for boot, unit, anchor in candidates[:MAX_SERVICES]:
        available = groups.get((boot, unit), ())
        if not any(row['reference'] == anchor['reference'] for _, row in available):
            coverage.append(f'{unit} | Incident report missing from targeted journal')
            continue
        rows, state = compare_unit(unit, available, anchor, loss, since)
        results.extend(rows)
        compared += bool(rows)
        coverage.append(f'{unit} | {state}')
    reason = f'{compared} of {len(coverage)} services had comparable history.'
    if len(candidates) > MAX_SERVICES:
        reason += ' Only the eight services with the latest reports were checked.'
    return {**summarize(results, reason, 'Review service coverage and include earlier time in the same boot.',
                       LIMIT), 'coverage_notes': coverage}
