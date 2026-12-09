"""Bounded, incident-aligned comparisons of already retained Atop measurements."""

from statistics import median

MIN_INTERVALS = 6
SUPPORTED_INTERVALS = 12
MAX_INTERVALS = 24
MAX_DEVIATIONS = 8
MIN_DAYS = 2
SUPPORTED_DAYS = 4
STRONG_MATCH_PERCENT = 90

# A minimum movement keeps tiny changes from looking important in a flat series.
# The final column controls triage priority. Resource stress precedes activity.
HOST_SERIES = (
    ('cpu_iowait_percent', 'CPU I/O wait', '%', 5, 'higher', 0,
     'Check the recorded disks, blocked tasks and storage warnings in this interval.'),
    ('cpu_steal_percent', 'CPU steal', '%', 5, 'higher', 0,
     'Compare steal with adjacent intervals and the host or provider metrics for the same time.'),
    ('cpu_execution_percent', 'CPU execution', '%', 10, 'either', 1,
     'Compare the recorded processes in this interval with the reference measurements.'),
    ('free_memory_percent', 'Recorded free RAM', '%', 10, 'lower', 1,
     'Check cache, OOM reports and service memory limits. Low free RAM alone does not establish memory pressure.'),
    ('used_swap_percent', 'Swap used', '%', 5, 'higher', 1,
     'Check recorded swap activity and OOM reports. Occupied swap alone does not establish active swapping.'),
)

EXTENDED_SERIES = (
    ('disks', 'device', 'io_milliseconds', 'Disk I/O time', 'ms/s', 100, 'higher', 1,
     'Check the same device for I/O errors and blocked tasks. I/O time does not establish saturation.'),
    ('interfaces', 'interface', 'receive_drops', 'Receive drops', 'drops/s', 1, 'higher', 0,
     'Check the same interface for drops, link events and service errors in the incident period.'),
    ('interfaces', 'interface', 'transmit_drops', 'Transmit drops', 'drops/s', 1, 'higher', 0,
     'Check the same interface for queue drops and service errors in the incident period.'),
    ('interfaces', 'interface', 'received_bytes', 'Receive traffic', 'KiB/s', 128, 'either', 2,
     'Compare the traffic with the expected workload and endpoint records for this interface.'),
    ('interfaces', 'interface', 'transmitted_bytes', 'Transmit traffic', 'KiB/s', 128, 'either', 2,
     'Compare the traffic with the expected workload and endpoint records for this interface.'),
)

NO_CAUSE = 'Comparison describes retained recording intervals. Workload, host/boot attribution and cause remain unverified.'


def preceding(samples, index):
    target = samples[index]
    host = target.get('recorded_hostname')
    interval = target['interval_s']
    if not host or interval <= 0 or target['since_boot']:
        return []
    prior = []
    newer = target
    for sample in reversed(samples[max(0, index - MAX_INTERVALS):index]):
        if (sample['since_boot'] or sample['interval_s'] != interval or sample.get('recorded_hostname') != host
                or sample.get('logical_cpus') != target.get('logical_cpus')
                or newer['timestamp_s'] - sample['timestamp_s'] != interval):
            break
        prior.append(sample)
        newer = sample
    return prior


def host_values(sample):
    values = {series[0]: sample.get(series[0]) for series in HOST_SERIES}
    total = sample.get('memory_total_bytes')
    free = sample.get('memory_free_bytes')
    if total and free is not None:
        values['free_memory_percent'] = 100 * free / total
    total = sample.get('swap_total_bytes')
    used = sample.get('swap_used_bytes')
    if total and used is not None:
        values['used_swap_percent'] = 100 * used / total
    return values


def comparable_values(prior, target, field, *, across_days):
    values = []
    capacity = {'free_memory_percent': 'memory_total_bytes', 'used_swap_percent': 'swap_total_bytes'}.get(field)
    for sample, readings in prior:
        value = readings.get(field)
        if value is not None and (not capacity or sample.get(capacity) == target.get(capacity)):
            values.append((sample, value))
        elif not across_days:
            break
    return values


def extended_index(sample):
    snapshot = sample.get('extended') or {}
    if snapshot.get('state') != 'available':
        return {}
    return {(kind, row[digest]): row for kind, digest in (('disks', 'device_sha256'),
                                                           ('interfaces', 'interface_sha256'))
            for row in snapshot.get(kind, ())}


def typical_band(values, floor):
    center = median(values)
    mad = median(abs(value - center) for value in values)
    return center, max(floor, 3 * 1.4826 * mad)


def comparison(label, unit, floor, direction, priority, check, current, observations, *,
               identity_limit=None, topology_known=True, days=None, minimum=None):
    if minimum is None:
        minimum = MIN_INTERVALS if days is None else MIN_DAYS
    if current is None or len(observations) < minimum:
        return None
    values = [value for _, value in observations]
    center, threshold = typical_band(values, floor)
    delta = current - center
    deviation = abs(delta) if direction == 'either' else delta if direction == 'higher' else -delta
    dates = [days[sample['timestamp_s']] for sample, _ in observations] if days is not None else []
    enough = (sum(day.get('process_match_percent', 0) >= STRONG_MATCH_PERCENT and day.get('shared_process_names', 0) >= 2
                  for day in dates) >= SUPPORTED_DAYS
              if dates else len(values) >= SUPPORTED_INTERVALS)
    supported = not identity_limit and topology_known and enough
    if identity_limit:
        reason = identity_limit
    elif days is not None:
        reason = f'{len(values)} prior days matched by time and recorded process activity.'
        if not supported:
            reason += ' A strong comparison needs four days with closely matching activity across multiple names.'
    elif not topology_known:
        reason = 'The recording does not retain the logical CPU count.'
    elif supported:
        reason = 'At least twelve comparable recorded intervals.'
    else:
        reason = 'Short run of comparable recorded intervals.'
    result = {'label': label, 'unit': unit, 'current': round(current, 2), 'median': round(center, 2),
            'delta': round(delta, 2), 'threshold': round(threshold, 2), 'intervals': len(values),
            'confidence': 'Well supported' if supported else 'Limited', 'reason': reason,
            'next_check': check, 'deviation': deviation >= threshold,
            'rank': (priority, -deviation / threshold, label)}
    if dates:
        result['dates'] = [day['date'] for day in dates]
    return result


def incident_sample_index(source):
    if source.get('correlation_limit_reached'):
        return None
    samples = source.get('samples', [])
    indexes = [row['sample_index'] for row in source.get('correlations', ())
               if 0 <= row['sample_index'] < len(samples)]
    return max(indexes, default=None)


def evaluate(source):
    if source.get('correlation_limit_reached'):
        return {'state': 'insufficient', 'reason': 'The recorded overlap list reached its limit.',
                'next_check': 'Select a shorter incident period to isolate the relevant finding.'}
    index = incident_sample_index(source)
    if index is None:
        return {'state': 'insufficient', 'reason': 'No retained recording interval overlaps an incident finding.',
                'next_check': 'Check the selected recording date and incident period.'}
    samples = source['samples']
    prior = preceding(samples, index)
    if len(prior) < MIN_INTERVALS:
        return {'state': 'insufficient',
                'reason': f'{len(prior)} comparable intervals precede the incident sample. At least six are required.',
                'next_check': 'Include more time before the incident and check for recording gaps, resets or sampling changes.'}

    return {**compare_samples(samples[index], prior), 'sample_index': index}


def compare_samples(target, prior, *, days=None):
    across_days = days is not None
    history = [(sample, host_values(sample)) for sample in prior]
    target_values = host_values(target)
    results = []
    attempted = 0
    for field, *spec in HOST_SERIES:
        if field == 'used_swap_percent' and target.get('swap_total_bytes') == 0:
            continue
        attempted += 1
        values = comparable_values(history, target, field, across_days=across_days)
        if result := comparison(*spec, target_values.get(field), values, days=days,
                                topology_known=target.get('logical_cpus') is not None):
            results.append(result)

    intervals = target['interval_s']
    extended_history = [(sample, extended_index(sample)) for sample in prior]
    target_extended = extended_index(target)
    for (kind, identifier), row in target_extended.items():
        for group, name, field, label, unit, floor, direction, priority, check in EXTENDED_SERIES:
            if group != kind:
                continue
            attempted += 1
            divisor = intervals * (1024 if unit == 'KiB/s' else 1)
            values = []
            for sample, snapshot in extended_history:
                candidate = snapshot.get((kind, identifier))
                if candidate is not None and candidate[name] == row[name] and field in candidate:
                    values.append((sample, candidate[field] / divisor))
                elif not across_days:
                    break
            if field in row and (result := comparison(f'{label} · {row[name]}', unit, floor, direction,
                                                       priority, check, row[field] / divisor, values, days=days,
                                                       identity_limit='Comparable recorded label. Device or interface identity remains unverified.')):
                results.append(result)

    basis = 'matching prior days' if across_days else 'preceding intervals'
    coverage = f'{len(results)} series compared across up to {len(prior)} {basis}.'
    if unavailable := attempted - len(results):
        coverage += f' {unavailable} lacked comparable measurements.'
    if not target_extended:
        coverage += ' No disk or interface series were retained for the incident interval.'
    return {**summarize(results, coverage, 'Review the exact failure records and any gaps for this period.', NO_CAUSE),
            'sample_index': target.get('sample_index'), 'timestamp_s': target['timestamp_s'], 'interval_s': intervals}


def summarize(results, reason, next_check, limit):
    deviations = sorted((row for row in results if row['deviation']), key=lambda row: row['rank'])
    return {'state': 'deviations' if deviations else 'no_deviations' if results else 'insufficient',
            'reason': reason, 'limited': any(row['confidence'] == 'Limited' for row in results),
            'deviations': [{key: value for key, value in row.items() if key not in {'rank', 'deviation'}}
                           for row in deviations[:MAX_DEVIATIONS]],
            'deviations_capped': len(deviations) > MAX_DEVIATIONS,
            'next_check': deviations[0]['next_check'] if deviations else next_check,
            'limit': limit}
