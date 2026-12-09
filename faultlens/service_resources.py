"""Attribute measured process resources using recorded membership and local journal evidence."""

from .evidence_links import journal_rows
from .journal import CLOCK_MAPPING_TOLERANCE_US, JOURNAL_DROPPED, JOURNAL_MISSED, SERVICE_LIFECYCLE
from .process_baselines import MAX_DISPLAY_PIDS, METRICS, process_metrics
from .recorded_baselines import MIN_DAYS, MIN_INTERVALS, comparison, incident_sample_index, preceding, summarize
from .recorded_cgroups import system_unit

US = 1_000_000
MAX_UNITS = 12
MIB = 1024 * 1024
DIRECT_METRICS = (
    ('cpu', 'cgroup CPU', '% CPU', 15, 'either', 1, 'Check CPU demand and the service CPU quota.'),
    ('memory', 'charged RAM', 'MiB', 32, 'higher', 1, 'Check service memory charges, limits and OOM evidence.'),
    ('read', 'cgroup reads', 'KiB/s', 128, 'higher', 2, 'Check the service read workload and storage latency.'),
    ('write', 'cgroup writes', 'KiB/s', 128, 'higher', 2, 'Check service writes, log volume and storage latency.'),
    ('cpu_pressure', 'cgroup CPU pressure', '%', 5, 'higher', 0, 'Check runnable work and CPU limits.'),
    ('memory_pressure', 'cgroup memory pressure', '%', 5, 'higher', 0, 'Check reclaim stalls, swap and the service memory limit.'),
    ('io_pressure', 'cgroup I/O pressure', '%', 5, 'higher', 0, 'Check storage errors and blocked I/O for this service.'),
)
LIMIT = ('Direct metrics cover the recorded service cgroup and descendants. Charged memory is a snapshot; '
         'Interval rates require consecutive readings for the same path. Process-derived RSS can count shared pages. '
         'References may cover different invocations. Recording boot identity and cause remain unverified.')


def cgroup_measurements(sample):
    return (sample.get('extended') or {}).get('cgroups', {}).get('measurements', {})


def direct_values(counters, interval, *, previous, logical_cpus):
    memory = counters['charged_memory_bytes']
    values = {'memory': memory / MIB} if memory is not None else {}
    if previous is None:
        return values
    user, system = counters['cpu_user_us'], counters['cpu_system_us']
    if (user is not None and system is not None and previous['cpu_user_us'] is not None
            and previous['cpu_system_us'] is not None and user + system <= 1.10 * logical_cpus * interval * US):
        values['cpu'] = 100 * (user + system) / (interval * US)
    for field, key in (('read', 'read_bytes'), ('write', 'write_bytes')):
        if counters[key] is not None and previous[key] is not None:
            values[field] = counters[key] / (1024 * interval)
    for field, key in (('cpu_pressure', 'cpu_some_us'), ('memory_pressure', 'memory_full_us'),
                       ('io_pressure', 'io_full_us')):
        if counters[key] is not None and previous[key] is not None and counters[key] <= interval * US:
            values[field] = 100 * counters[key] / (interval * US)
    return values


def service_groups(sample, previous=None):
    extended = sample.get('extended') or {}
    memberships = extended.get('cgroups') or {}
    if sample['since_boot']:
        return {}
    groups = {}
    measured = {row['pid']: row for row in extended.get('process_details', ()) if row['included_in_aggregate']}
    members = memberships.get('members', {})
    counters = cgroup_measurements(sample)
    earlier = cgroup_measurements(previous) if previous is not None else {}
    for path in dict.fromkeys((*members, *counters)):
        unit = system_unit(path)
        if unit is None:
            continue
        parts = path.split('/')
        root = '/'.join(parts[:parts.index(unit) + 1])
        group = groups.setdefault(unit, {'root': root, 'members': 0 if memberships.get('state') == 'available' else None,
                                         'processes': {}, 'cpu': 0, 'rss': 0, 'faults': 0, 'direct': {}})
        if group['root'] != root:
            group['root'] = None
            group['direct'] = {}
            continue
        if path == root and path in counters:
            group['direct'] = direct_values(counters[path], sample['interval_s'],
                                            previous=earlier.get(path), logical_cpus=sample['logical_cpus'])
        for pid in members.get(path, ()):
            group['members'] += 1
            row = measured.get(pid)
            if row is not None:
                group['processes'][pid] = (path, row['name'])
                for field, value in process_metrics(row, sample['interval_s']).items():
                    group[field] += value
    return groups


def journal_evidence(child, hostname):
    by_cursor = {}
    boot = child.get('selected_boot', {}).get('boot_id')
    for _, rows, _ in journal_rows(child, child.get('journal_records', ())):
        for record in rows:
            ref = record['reference']
            if (boot and ref['boot_id'] == boot and record.get('reported_hostname') == hostname
                    and ref.get('cursor_sha256')):
                by_cursor.setdefault(ref['cursor_sha256'], record)
    return list(by_cursor.values())


def manager_event(unit, row):
    meta = row['metadata']
    if (meta['pid'], meta['uid'], meta['comm']) == ('1', '0', 'systemd') and (
            row.get('unit_metadata', {}).get('UNIT') == unit):
        return SERVICE_LIFECYCLE.get(meta['message_id'])
    return None


def successful_start(kind, row):
    return (kind == 'started' and 'JOB_RESULT' not in row.get('rejected_unit_metadata', ())
            and row.get('unit_metadata', {}).get('JOB_RESULT', 'done') == 'done')


def complete_journal_search(child):
    queries = child.get('global_query_coverage', {})
    return all(queries.get(key, {}).get('state') == 'available' and not queries[key].get('record_limit_reached')
               for key in ('tail', 'systemd_events'))


def association(unit, group, target, records, *, complete_search):
    def result(status, reason, invocation=None, evidence=(), interval_transition=False):
        return {'status': status, 'reason': reason, 'invocation_id': invocation, 'records': list(evidence),
                'interval_transition': interval_transition}

    end = target['timestamp_s'] * US
    start = end - target['interval_s'] * US
    lifecycle = []
    senders = []
    conflicting = []
    for row in records:
        meta, ref = row['metadata'], row['reference']
        stamp = ref['realtime_us']
        if stamp > end:
            continue
        fields = row.get('unit_metadata', {})
        if kind := manager_event(unit, row):
            lifecycle.append((kind, row))
        pid = int(meta['pid']) if meta['pid'].isascii() and meta['pid'].isdigit() else None
        process = group['processes'].get(pid)
        if process and start < stamp <= end and process[1] == meta['comm']:
            if fields.get('_SYSTEMD_UNIT') == unit and row.get('systemd_cgroup') == process[0]:
                senders.append(row)
            elif fields.get('_SYSTEMD_UNIT') and row.get('systemd_cgroup'):
                conflicting.append(row)
    transitions = [row for _, row in lifecycle if start < row['reference']['realtime_us'] <= end]
    if transitions or conflicting:
        return result('Uncertain', 'Lifecycle reports or sender cgroups disagree with a single invocation across the interval.',
                      evidence=[*transitions, *conflicting][:8], interval_transition=bool(transitions))
    lifecycle.sort(key=lambda event: event[1]['reference']['monotonic_us'])
    if (len(lifecycle) > 1 and lifecycle[-2][1]['reference']['monotonic_us']
            == lifecycle[-1][1]['reference']['monotonic_us']):
        return result('Uncertain', 'The latest service lifecycle reports share a monotonic timestamp.',
                      evidence=[event[1] for event in lifecycle[-2:]])

    manager = None
    if lifecycle:
        kind, row = lifecycle[-1]
        if successful_start(kind, row):
            manager = row
        elif senders:
            return result('Uncertain', 'Sender records follow an unresolved service lifecycle transition.',
                          evidence=[row, *senders[:7]])
    sender_evidence = {row['metadata']['pid']: row for row in senders}
    evidence = ([manager] if manager else []) + list(sender_evidence.values())[:7]
    clock_records = ([manager] if manager else []) + senders
    offsets = [row['reference']['realtime_us'] - row['reference']['monotonic_us'] for row in clock_records]
    if offsets and max(offsets) - min(offsets) > CLOCK_MAPPING_TOLERANCE_US:
        return result('Uncertain', 'Journal clock mapping changed between the membership evidence.',
                      evidence=evidence)
    identities = {row.get('unit_metadata', {}).get('_SYSTEMD_INVOCATION_ID') for row in senders}
    manager_id = manager.get('unit_metadata', {}).get('INVOCATION_ID') if manager else None
    ids = (identities | {manager_id}) - {None}
    if len(ids) > 1:
        conflicting_ids = {row.get('unit_metadata', {}).get('_SYSTEMD_INVOCATION_ID'): row for row in senders}
        evidence = ([manager] if manager else []) + list(conflicting_ids.values())[:7]
        return result('Uncertain', 'Journal records report different invocation IDs for this interval.', evidence=evidence)
    if not ids:
        return result('Unverified', 'The recording identifies the service cgroup. No matching invocation ID was retained.',
                      evidence=evidence)
    identity = next(iter(ids))
    loss = any(row['metadata']['transport'] == 'driver'
               and row['metadata']['message_id'] in {JOURNAL_DROPPED, JOURNAL_MISSED}
               and (manager['reference']['realtime_us'] if manager else start) <= row['reference']['realtime_us'] <= end
               for row in records)
    agreeing = {row['metadata']['pid'] for row in senders
                if row['unit_metadata'].get('_SYSTEMD_INVOCATION_ID') == identity}
    measured = len(group['processes'])
    if complete_search and not loss and manager_id == identity and measured and len(agreeing) == measured == group['members']:
        return result('Supported', 'The manager start and matching in-interval senders report the same invocation.',
                      identity, evidence)
    if agreeing and group['members'] is not None and len(agreeing) < group['members']:
        reason = f'Only {len(agreeing)} of {group["members"]} recorded members supplied matching invocation evidence.'
    else:
        reason = 'Journal evidence suggests this invocation. Independent agreement or lifecycle coverage is incomplete.'
    return result('Possible', reason, identity, evidence)


def same_population(prior, reference):
    if not prior or not reference['members'] or not reference['root'] or prior['root'] != reference['root'] or prior['members'] != reference['members']:
        return False
    old, current = prior['processes'], reference['processes']
    return (len(old) == len(current) == reference['members']
            and {path for path, _ in old.values()} == {path for path, _ in current.values()})


def direct_reference(unit, root, field, history, local):
    earlier = []
    days = {}
    for day, groups in history:
        reference = groups.get(unit, {})
        value = reference.get('direct', {}).get(field)
        if reference.get('root') == root and value is not None:
            earlier.append(({'timestamp_s': day['timestamp_s']}, value))
            days[day['timestamp_s']] = day
    if len(days) >= MIN_DAYS:
        return earlier, days
    earlier = []
    for sample, groups in local:
        reference = groups.get(unit, {})
        value = reference.get('direct', {}).get(field)
        if reference.get('root') != root or value is None:
            break
        earlier.append((sample, value))
    return earlier, None


def direct_comparisons(unit, group, history, local, details, link):
    rows = []
    for field, label, value_unit, floor, direction, priority, check in DIRECT_METRICS:
        current = group['direct'].get(field)
        if current is None or (link['interval_transition'] and field != 'memory'):
            continue
        earlier, days = direct_reference(unit, group['root'], field, history, local)
        reason = 'Compared direct recorded cgroup measurements from the same service path.'
        row = comparison(f'{unit} / {label}', value_unit, floor, direction, priority, check,
                         current, earlier, days=days, identity_limit=reason)
        if row:
            row['details'] = {**details, 'Measurement source': 'Atop cgroup counters (CGR)'}
            if days and any(day.get('cgroup_time_only') for day in days.values()):
                row['details']['Reference match'] = 'Same local time and day type. Process workload was unverified on some dates.'
            row['records'] = link['records']
            rows.append(row)
    return rows


def build(child):
    source = child.get('atop', {})
    history = source.get('service_resource_history', ())
    if 'process_baseline' not in source:
        return None
    index = incident_sample_index(source)
    if index is None:
        return summarize([], 'No incident recording interval could be selected.',
                         'Check extended Atop coverage for the selected incident.', LIMIT)
    samples = source['samples']
    target = samples[index]
    prior = preceding(samples, index)
    current = service_groups(target, prior[0] if prior else None)
    if not current:
        state = (target.get('extended') or {}).get('cgroups', {}).get('state')
        reason = ('Recorded cgroup membership is ambiguous.' if state == 'ambiguous'
                  else 'No system service PID membership was retained in the incident sample.')
        return summarize([], reason, 'Check the recorded cgroup coverage and the original service journal.', LIMIT)
    local = [(sample, service_groups(sample, previous)) for sample, previous in
             zip(prior, [*prior[1:], None])]
    journal = journal_evidence(child, target['recorded_hostname'])
    complete_search = complete_journal_search(child)
    results = []
    associations = []
    compared = 0
    active_units = {row.get('unit_metadata', {}).get('UNIT') for row in journal
                    if SERVICE_LIFECYCLE.get(row['metadata']['message_id']) in {'failed', 'restart'}
                    and (target['timestamp_s'] - target['interval_s']) * US < row['reference']['realtime_us']
                    <= target['timestamp_s'] * US}
    def rank(item):
        unit, group = item
        return (unit not in active_units, -max(group['direct'].get('cpu', group['cpu']) / 15,
                                              group['direct'].get('memory', group['rss']) / 32, group['faults']), unit)

    ranked = sorted(current.items(), key=rank)
    for unit, group in ranked[:MAX_UNITS]:
        if not group['root']:
            reason = 'The same unit name appears under different cgroup roots.'
            associations.append({'unit': unit, 'coverage': 'Ambiguous cgroup membership',
                                 'details': {'Unit': unit, 'Invocation link': 'Uncertain | ' + reason},
                                 'status': 'Uncertain', 'invocation_id': None, 'reason': reason, 'records': []})
            continue
        link = association(unit, group, target, journal, complete_search=complete_search)
        pids = sorted(group['processes'])
        coverage = (f'{len(pids)} of {group["members"]} recorded members measured'
                    if group['members'] is not None else 'Process membership unavailable')
        details = {'Unit': unit, 'Invocation': link['invocation_id'] or 'Unverified',
                   'Invocation link': f'{link["status"]} | {link["reason"]}', 'Process coverage': coverage,
                   'Measured PIDs': ', '.join(map(str, pids[:MAX_DISPLAY_PIDS])) or 'None'}
        if pids:
            paths = sorted({path for path, _ in group['processes'].values()})
            details['Recorded cgroups'] = paths[:MAX_DISPLAY_PIDS]
            details['Measured resources'] = (f'{group["cpu"]:g}% CPU | {group["rss"]:g} MiB resident RAM | '
                                             f'{group["faults"]:g} major faults/s')
        direct_fields = [metric for metric in DIRECT_METRICS if metric[0] in group['direct']]
        if direct_fields:
            details['Cgroup measurements'] = [f'{label}: {group["direct"][field]:g} {value_unit}'
                                              for field, label, value_unit, *_ in direct_fields]
            if link['interval_transition']:
                details['Cgroup rate limit'] = 'A service lifecycle change makes interval rates uncertain.'
        direct = direct_comparisons(unit, group, history, local, details, link)
        if direct_fields:
            coverage_note = f'{len(direct)} of {len(direct_fields)} available cgroup metrics compared'
            details['Cgroup comparison coverage'] = coverage_note
            for row in direct:
                row['details']['Cgroup comparison coverage'] = coverage_note
            if any(row['details'].get('Reference match') for row in direct):
                details['Reference match'] = 'Process workload was unverified on some cgroup reference dates.'
        associations.append({'unit': unit, 'coverage': coverage, 'details': details, **link})
        results.extend(direct)
        days = {}
        for day, groups in history:
            if not day.get('cgroup_time_only') and same_population(groups.get(unit), group):
                days[day['timestamp_s']] = day
        if len(days) >= MIN_DAYS:
            earlier = [({'timestamp_s': day['timestamp_s']}, groups[unit]) for day, groups in history
                       if day['timestamp_s'] in days]
        else:
            days = None
            earlier = []
            for sample, groups in local:
                if not same_population(groups.get(unit), group):
                    break
                earlier.append((sample, groups[unit]))
        comparable_processes = len(earlier) >= (MIN_DAYS if days is not None else MIN_INTERVALS)
        fallback_metrics = [metric for metric in METRICS if comparable_processes and
                           {'cpu': 'cpu', 'rss': 'memory'}.get(metric[0]) not in group['direct']]
        compared += bool(direct or fallback_metrics)
        identity = 'Comparable recorded service cgroups and measured process count. ' + link['reason']
        for field, label, value_unit, floor, priority, check in fallback_metrics:
            if link['status'] != 'Supported':
                check = 'Check the service invocation in the same-boot journal before attributing this resource change.'
            series = [(sample, reading[field]) for sample, reading in earlier]
            row = comparison(f'{unit} / {label}', value_unit, floor, 'either' if field == 'cpu' else 'higher',
                             priority, check, group[field], series, days=days, identity_limit=identity)
            row['details'] = {**details, 'Measurement source': 'Sum of recorded process measurements'}
            row['records'] = link['records']
            results.append(row)
    reason = f'{compared} of {len(associations)} displayed services had comparable resource history.'
    if len(current) > MAX_UNITS:
        reason += f' The display prioritizes {MAX_UNITS} services by incident reports and measured resource activity.'
    return {**summarize(results, reason, 'Check recorded membership coverage and the journal for the affected service.',
                        LIMIT), 'associations': associations, 'timestamp_s': target['timestamp_s'],
            'interval_s': target['interval_s'], 'sample_index': index}
