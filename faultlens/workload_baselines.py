"""Match a bounded set of daily Atop recordings by time and observed process mix."""

from collections import Counter
from datetime import datetime, timedelta
from itertools import islice

from .recorded_baselines import MIN_DAYS, compare_samples, incident_sample_index, preceding
from .recordings import recording_date

LOOKBACK_DAYS = 14
MAX_REPLAYS = 4
CONTEXT_INTERVALS = 2
MATCH_PERCENT = 75
MAX_WINDOW_S = 3600
MAX_SHIFT_S = 300
INGRESS_COUNTERS = {'tcp_passive_opens': 'TCP passive opens', 'udp_in_datagrams': 'received UDP datagrams'}
MIN_VOLUME_EVENTS = 20
LIMIT = ('Matching uses active process names and counts before the measured intervals. '
         'When available, host-wide TCP and UDP counters rule out large differences in incoming activity. '
         'These counts cannot establish application request volume, workload equivalence or cause. '
         'Recording host and boot identity remain unverified.')


def workload(history):
    mix = Counter()
    if len(history) < CONTEXT_INTERVALS:
        return mix
    for sample in history[:CONTEXT_INTERVALS]:
        snapshot = sample.get('extended') or {}
        active = Counter(row['name'] for row in snapshot.get('process_details', ())
                         if row['included_in_aggregate'] and row['user_cpu_ticks'] + row['system_cpu_ticks'] > 0)
        if (snapshot.get('state') != 'available' or not active
                or (snapshot.get('processes') or {}).get('state') == 'partial'):
            return Counter()
        mix.update(active)
    return mix


def ingress_counts(context):
    """Count only fields present throughout the same contiguous reference context."""
    if len(context) != CONTEXT_INTERVALS:
        return {}
    snapshots = [(sample.get('extended') or {}).get('network_protocols') or {} for sample in context]
    result = {}
    for field in INGRESS_COUNTERS:
        values = [snapshot.get(field) for snapshot in snapshots]
        if all(type(value) is int and value >= 0 for value in values):
            result[field] = sum(values)
    return result


def compare_ingress(expected, observed):
    comparisons = {}
    for field in INGRESS_COUNTERS:
        if field not in expected or field not in observed:
            continue
        left, right = expected[field], observed[field]
        largest = max(left, right)
        if largest >= MIN_VOLUME_EVENTS:
            comparisons[field] = {'incident': left, 'reference': right,
                                  'comparable': 2 * min(left, right) >= largest}
    return comparisons


def local_timestamp(wall_time):
    """Accept a local wall time only when both folds resolve to the same instant."""
    try:
        first = int(wall_time.replace(fold=0).timestamp())
        second = int(wall_time.replace(fold=1).timestamp())
        if first == second and datetime.fromtimestamp(first) == wall_time:
            return first
    except (OSError, OverflowError, ValueError):
        pass
    return None


def replay_windows(timestamp, interval):
    incident = datetime.fromtimestamp(timestamp)
    shift = min(MAX_SHIFT_S, interval // 2)
    if (CONTEXT_INTERVALS + 1) * interval + 2 * shift > MAX_WINDOW_S:
        return
    dates = (incident - timedelta(days=offset) for offset in range(1, LOOKBACK_DAYS + 1))
    same_day_type = (wall for wall in dates if (wall.weekday() < 5) == (incident.weekday() < 5))
    for wall_time in islice(same_day_type, MAX_REPLAYS):
        filename = recording_date(wall_time.strftime('%Y%m%d'))
        first = wall_time - timedelta(seconds=(CONTEXT_INTERVALS + 1) * interval + shift)
        last = wall_time + timedelta(seconds=shift)
        start, center, end = map(local_timestamp, (first, wall_time, last))
        if None in (start, center, end) or start < 0 or end - start != (last - first).total_seconds():
            yield filename, None
            continue
        if first.date() == last.date():
            yield filename, (start, center, end, [(filename, start, end)])
            continue
        midnight = last.replace(hour=0, minute=0, second=0)
        boundary = local_timestamp(midnight)
        if boundary is None:
            yield filename, None
            continue
        parts = [(recording_date(first.strftime('%Y%m%d')), start, boundary - 1),
                 (recording_date(last.strftime('%Y%m%d')), boundary, end)]
        yield filename, (start, center, end, parts)


def same_configuration(target, sample):
    return all(target[field] == sample[field] for field in
               ('recorded_hostname', 'logical_cpus', 'interval_s', 'memory_total_bytes', 'swap_total_bytes'))


def match_day(values, target, expected, expected_ingress, start, center, end):
    shift = end - center
    for index, sample in enumerate(values):
        if abs(sample['timestamp_s'] - center) > shift or sample['since_boot'] or not same_configuration(target, sample):
            continue
        context = preceding(values, index)[:CONTEXT_INTERVALS]
        if (len(context) < CONTEXT_INTERVALS or context[-1]['timestamp_s'] - sample['interval_s'] < start
                or not all(same_configuration(target, previous) for previous in context)):
            continue
        found = workload(context)
        if found:
            shared = expected & found
            overlap = shared.total()
            population = (expected | found).total()
            if overlap * 100 >= MATCH_PERCENT * population:
                ingress = compare_ingress(expected_ingress, ingress_counts(context))
                yield index, round(100 * overlap / population), len(shared), ingress


def match_cgroup_day(values, target, expected, center, end, paths):
    from .service_resources import service_groups

    candidates = []
    for index, sample in enumerate(values):
        distance = abs(sample['timestamp_s'] - center)
        if distance > end - center or sample['since_boot'] or not same_configuration(target, sample):
            continue
        prior = preceding(values, index)
        if expected and workload(prior):
            continue  # A known workload mismatch cannot become a time-only match.
        groups = service_groups(sample, prior[0] if prior else None)
        if any(group['direct'] and group['root'] in paths for group in groups.values()):
            candidates.append((distance, index))
    return min(candidates)[1] if candidates else None


def evaluate_days(source, read):
    from .atop import MAX_OUTPUT_BYTES, samples
    from .service_resources import service_groups

    coverage = []
    result = {'state': 'insufficient', 'limit': LIMIT, 'day_coverage': coverage}
    index = incident_sample_index(source)
    if index is None:
        return {**result, 'reason': 'No incident interval could be selected reliably.',
                'next_check': 'Check the incident period and its Atop coverage.'}
    retained = source['samples']
    target = retained[index]
    interval = target['interval_s']
    context = preceding(retained, index)[:CONTEXT_INTERVALS]
    expected = workload(context) if all(same_configuration(target, previous) for previous in context) else Counter()
    expected_ingress = ingress_counts(context) if expected else {}
    target_groups = service_groups(target, context[0] if context else None)
    cgroup_paths = {group['root'] for group in target_groups.values() if group['root'] and group['direct']}
    timestamp = target['timestamp_s']
    context_span = (CONTEXT_INTERVALS + 1) * interval
    try:
        wall_time = datetime.fromtimestamp(timestamp)
        context_start = wall_time - timedelta(seconds=context_span)
    except (OSError, OverflowError, ValueError):
        wall_time = context_start = None
    if (wall_time is None or local_timestamp(wall_time) != timestamp
            or (expected and local_timestamp(context_start) != timestamp - context_span)):
        return {**result, 'reason': 'The incident sample falls in an ambiguous local clock window.',
                'next_check': 'Choose an incident period with an unambiguous local time.'}
    if not expected and not cgroup_paths:
        return {**result, 'reason': 'No comparable process activity in two intervals before the incident.',
                'next_check': 'Include more time before the incident and check extended Atop process coverage.'}

    days, matched, service_history = {}, [], []
    try:
        windows = list(replay_windows(target['timestamp_s'], interval))
    except (OSError, OverflowError, ValueError):
        windows = []
    if not windows:
        return {**result, 'reason': 'The sampling or date does not fit the bounded daily replay window.',
                'next_check': 'Review the Atop sampling interval and retained recording dates.'}
    consumed = calls = 0
    for filename, window in windows:
        day = {'date': filename}
        coverage.append(day)
        if window is None:
            day['state'] = 'Ambiguous local clock window'
            continue
        start, center, end, parts = window
        day['recording_dates'] = [date for date, _, _ in parts]
        if calls + len(parts) > MAX_REPLAYS:
            day['state'] = 'Replay count limit reached'
            continue
        values = []
        for date, first, last in parts:
            if consumed >= MAX_OUTPUT_BYTES:
                day['state'] = 'Replay size limit reached'
                break
            calls += 1
            captured = read(date, first, last)
            if captured.state not in {'completed', 'window_complete'} or (
                    captured.state == 'completed' and captured.returncode != 0):
                day['state'] = {'recording_missing': 'Recording missing', 'permission_denied': 'Access denied',
                                'missing': 'Atop unavailable'}.get(captured.state, 'Replay unavailable')
                day['failed_recording_date'] = date
                break
            try:
                consumed += len(captured.stdout.encode())
                if consumed > MAX_OUTPUT_BYTES:
                    day['state'] = 'Replay size limit reached'
                    break
                values.extend(sample for sample in samples(captured.stdout, extended=True)
                              if first <= sample['timestamp_s'] <= last)
            except (OSError, OverflowError, ValueError):
                day['state'] = 'Unsupported recording'
                day['failed_recording_date'] = date
                break
        if 'state' in day:
            continue
        selected = rejected = None
        if expected:
            matches = sorted(match_day(values, target, expected, expected_ingress, start, center, end),
                             key=lambda item: (abs(values[item[0]]['timestamp_s'] - center), -item[1], item[0]))
            for match in matches:
                if all(row['comparable'] for row in match[3].values()):
                    selected = match
                    break
                if rejected is None:
                    rejected = match
        if selected is not None:
            candidate, similarity, shared_names, ingress = selected
            sample = values[candidate]
            stamp = sample['timestamp_s']
            day.update(state='Matched', timestamp_s=stamp, process_match_percent=similarity,
                       shared_process_names=shared_names, ingress_comparison=ingress)
            matched.append(sample)
            days[stamp] = day
        elif rejected is not None:
            day.update(state='Recorded ingress volume differs', ingress_comparison=rejected[3])
            continue
        elif cgroup_paths:
            candidate = match_cgroup_day(values, target, expected, center, end, cgroup_paths)
            if candidate is not None:
                day.update(state='Cgroup reference only', timestamp_s=values[candidate]['timestamp_s'],
                           cgroup_time_only=True)
        else:
            candidate = None
        if candidate is None:
            day['state'] = 'No comparable interval or workload'
            continue
        prior = preceding(values, candidate)
        service_history.append((day, service_groups(values[candidate], prior[0] if prior else None)))

    result['service_resource_history'] = service_history
    if len(days) < MIN_DAYS:
        return {**result, 'reason': f'{len(days)} matching prior days. At least two are required.',
                'next_check': 'Open Coverage and limits to see why earlier dates did not match.'}
    from .process_baselines import evaluate_processes

    return {**result, **compare_samples(target, matched, days=days), 'limit': LIMIT,
            'process_baseline': evaluate_processes(source, matched, days)}
