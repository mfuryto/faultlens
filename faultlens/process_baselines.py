"""Interval comparisons for recorded process names and cgroup membership."""

from .recorded_baselines import MIN_DAYS, MIN_INTERVALS, comparison, incident_sample_index, preceding, summarize

MIB = 1024 * 1024
MAX_DISPLAY_PIDS = 8
METRICS = (
    ('cpu', 'CPU', '% CPU', 15, 1,
     'Check the process workload and the CPU readings around this interval.'),
    ('rss', 'resident RAM', 'MiB', 32, 2,
     'Check per-process memory, application limits and OOM reports. Shared pages can be counted more than once.'),
    ('faults', 'major faults', 'faults/s', 1, 0,
     'Check major faults alongside swap activity and storage latency for this interval.'),
)
IDENTITY = 'Comparable recorded process name and instance count. Executable and systemd identity remain unverified.'
LIMIT = ('Only recorded process rows are compared. Threads, exited processes and RESET aggregates are excluded. '
         'CPU percentages are relative to one logical CPU. Resident RAM is a snapshot and may include shared pages. '
         'Recorded cgroups distinguish groups at sample time. Executable and invocation identity remain unverified.')


def process_metrics(row, interval):
    return {'cpu': 100 * (row['user_cpu_ticks'] + row['system_cpu_ticks']) / (row['clock_ticks_per_second'] * interval),
            'rss': row['reported_resident_bytes'] / MIB,
            'faults': row['reported_major_page_faults'] / interval}


def process_groups(sample):
    extended = sample.get('extended') or {}
    if (sample['since_boot'] or extended.get('state') != 'available'
            or (extended.get('processes') or {}).get('state') == 'partial'):
        return {}
    cgroups = extended.get('cgroups') or {}
    members = cgroups.get('members', {}) if cgroups.get('state') == 'available' else {}
    paths = {pid: path for path, pids in members.items() for pid in pids}
    groups = {}
    for row in extended.get('process_details', ()):
        if not row['included_in_aggregate']:
            continue
        by_path = groups.setdefault(row['name'], {})
        group = by_path.setdefault(paths.get(row['pid']), {'pids': [], 'cpu': 0, 'rss': 0, 'faults': 0})
        group['pids'].append(row['pid'])
        for field, value in process_metrics(row, sample['interval_s']).items():
            group[field] += value
    return groups


def comparable(name, path, count, history, *, contiguous):
    values = []
    recorded_path = path
    for sample, groups in history:
        by_path = groups.get(name, {})
        match = path
        if path is None:
            if len(by_path) != 1:
                if contiguous:
                    break
                continue
            match = next(iter(by_path))
        group = by_path.get(match)
        if group and len(group['pids']) == count:
            if match is not None and recorded_path is not None and recorded_path != match:
                if contiguous:
                    break
                return []
            recorded_path = recorded_path or match
            values.append((sample, group))
        elif contiguous:
            break
    return values


def evaluate_processes(source, matched=(), days=None):
    index = incident_sample_index(source)
    if index is None:
        return summarize([], 'No incident interval could be selected reliably.',
                         'Check the incident period and its extended Atop coverage.', LIMIT)
    target = source['samples'][index]
    current = process_groups(target)
    nearby = [(sample, process_groups(sample)) for sample in preceding(source['samples'], index)]
    historic = [(sample, process_groups(sample)) for sample in matched]
    results = []
    compared = 0
    identities = [(name, path, group) for name, by_path in current.items() for path, group in by_path.items()]
    for name, path, group in identities:
        if path is None and len(current[name]) != 1:
            continue
        count = len(group['pids'])
        values = comparable(name, path, count, historic, contiguous=False)
        matched_dates = days if len(values) >= MIN_DAYS else None
        if matched_dates is None:
            values = comparable(name, path, count, nearby, contiguous=True)
        if len(values) < (MIN_DAYS if matched_dates is not None else MIN_INTERVALS):
            continue
        compared += 1
        pids = ', '.join(map(str, sorted(group['pids'])[:MAX_DISPLAY_PIDS]))
        if count > MAX_DISPLAY_PIDS:
            pids += f' and {count - MAX_DISPLAY_PIDS} more'
        details = {'Recorded instances': str(count), 'PIDs in the incident sample': pids}
        title, basis = name, IDENTITY
        if path:
            details['Recorded cgroup'] = path
            title = f'{name} ({path})'
            basis = 'Recorded name, instance count and cgroup match. Executable and invocation identity remain unverified.'
        for field, label, unit, floor, priority, check in METRICS:
            measurements = [(sample, readings[field]) for sample, readings in values]
            result = comparison(f'{title} / {label}', unit, floor, 'either' if field == 'cpu' else 'higher',
                                priority, check,
                                group[field], measurements, identity_limit=basis, days=matched_dates)
            result['details'] = details
            results.append(result)
    reason = (f'{compared} of {len(identities)} recorded process groups had comparable history.' if current
              else 'No usable process measurements in the incident interval.')
    if compared < len(identities):
        reason += ' Missing rows and changes in recorded cgroup or instance count can exclude a reference.'
    check = ('Open the recorded process rows and compare them with application logs for this interval.' if results else
             'Check whether the same process names, cgroups and instance counts appear in earlier extended recordings.')
    return {**summarize(results, reason, check, LIMIT), 'timestamp_s': target['timestamp_s'],
            'interval_s': target['interval_s'], 'sample_index': index}
