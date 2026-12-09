"""Bounded direct cgroup comparisons around retained systemd restart evidence."""

from statistics import median

from .application_health import assess_application, targeted_reader
from .journal import CLOCK_MAPPING_TOLERANCE_US, JOURNAL_DROPPED, JOURNAL_MISSED
from .recorded_baselines import comparison, preceding, summarize
from .service_resources import (DIRECT_METRICS, US, association, cgroup_measurements,
                                complete_journal_search, journal_evidence, manager_event, service_groups,
                                successful_start)
from .recorded_cgroups import system_unit
from .restart_recovery import MAX_REFERENCES, recovery_assessment

MAX_CASES = 6
MAX_PHASE_INTERVALS = 6
MIN_PHASE_INTERVALS = 2
LIMIT = ('Only retained direct cgroup readings in this inquiry are compared. Clean intervals must lie within a '
         'journal-supported invocation. Atop boot identity, continuous membership and the effect of a restart remain unverified.')
NEXT = 'Open the restart records and check which resource readings changed across the two invocations.'


def stamp(row):
    return row['reference']['realtime_us']


def invocation(row):
    return row.get('unit_metadata', {}).get('INVOCATION_ID') if row else None


def journal_loss(records, start, end):
    return [row for row in records if row['metadata']['transport'] == 'driver'
            and row['metadata']['message_id'] in {JOURNAL_DROPPED, JOURNAL_MISSED} and start <= stamp(row) <= end]


def restart_candidates(unit, journal):
    events = sorted(((kind, row) for row in journal if (kind := manager_event(unit, row))),
                    key=lambda event: event[1]['reference']['monotonic_us'])
    previous = None
    between = []
    for index, (kind, row) in enumerate(events):
        if kind == 'started':
            if successful_start(kind, row) and (between or previous):
                # A different successful start is useful evidence even when the old end is missing.
                if previous is None or between or invocation(previous) != invocation(row):
                    yield unit, previous, between, row, events[index + 1][1] if index + 1 < len(events) else None
            previous = row if successful_start(kind, row) else None
            between = []
        elif kind in {'stopped', 'failed', 'restart', 'starting'}:
            between.append((kind, row))
    if between and any(kind == 'restart' for kind, _ in between):
        yield unit, previous, between, None, None


def pair_reason(before, boundary, after, events, next_event, complete):
    if after is None:
        return 'No successful start was retained after the restart schedule.'
    if not boundary:
        return 'The earlier invocation has no retained stop, failure or restart boundary.'
    before_id = invocation(before) or invocation(boundary)
    after_id = invocation(after)
    if not before_id or not after_id or before_id == after_id:
        return 'Two distinct manager invocation IDs are required.'
    if not complete:
        return 'Journal lifecycle coverage is incomplete or capped.'
    if next_event and (next_event['reference']['monotonic_us'] <= after['reference']['monotonic_us']
                       or stamp(next_event) <= stamp(after)):
        return 'The successful start and the next lifecycle record have ambiguous order.'
    rows = ([before] if before else []) + [row for _, row in events] + [after]
    if any({'INVOCATION_ID', 'JOB_RESULT'}.intersection(row.get('rejected_unit_metadata', ())) for row in rows):
        return 'A lifecycle report has invalid invocation or job result metadata.'
    refs = [row['reference'] for row in rows]
    offsets = [ref['realtime_us'] - ref['monotonic_us'] for ref in refs]
    if (max(offsets) - min(offsets) > CLOCK_MAPPING_TOLERANCE_US
            or any(a['monotonic_us'] >= b['monotonic_us'] or a['realtime_us'] >= b['realtime_us']
                   for a, b in zip(refs, refs[1:]))):
        return 'Journal clock mapping or lifecycle order is ambiguous across the restart.'
    if (invocation(boundary) not in {None, before_id}
            or any(invocation(row) not in {None, before_id, after_id} for _, row in events)):
        return 'Lifecycle records disagree on the invocations involved in the restart.'
    return None


def interval_bounds(sample):
    return ((sample['timestamp_s'] - sample['interval_s']) * US, sample['timestamp_s'] * US)


def selected_intervals(readings, before, boundary, after, next_event):
    pivot = stamp(boundary or after)
    old_start = stamp(before) if before else 0
    new_start = stamp(after) if after else pivot
    new_end = stamp(next_event) if next_event else float('inf')
    early, middle, late = [], [], []
    for sample, group in readings:
        start, end = interval_bounds(sample)
        if end <= pivot and end > old_start:
            early.append((sample, group, 'Before'))
        elif after and start >= new_start and end <= new_end:
            late.append((sample, group, 'After'))
        elif (not after or start < new_start) and end > pivot:
            middle.append((sample, group, 'Boundary'))
        elif next_event and start < new_end < end and start >= new_start:
            middle.append((sample, group, 'Boundary'))
    shown = sorted([*early[-MAX_PHASE_INTERVALS:], *middle[-MAX_PHASE_INTERVALS:], *late[:MAX_PHASE_INTERVALS]],
                   key=lambda item: item[0]['timestamp_s'])
    return shown, len(early) + len(middle) + len(late) - len(shown), late


def interval_row(unit, sample, group, phase, pair, journal, window):
    before, boundary, after, next_event, problem = pair
    start, end = interval_bounds(sample)
    since, until = window.get('since_realtime_us'), window.get('until_realtime_us')
    expected = before if phase == 'Before' else after
    expected_id = invocation(expected) or (invocation(boundary) if phase == 'Before' else None)
    row = {'phase': phase, 'start_us': start, 'end_us': end, 'sample_index': sample['sample_index'],
           'status': 'Uncertain', 'invocation_id': None, 'reason': problem, 'values': {}, 'records': []}
    evidence = [record for record in (before, boundary, after, next_event) if record]
    if problem:
        row['records'] = evidence
        return row
    if phase == 'Boundary' or (phase == 'Before' and ((before and start < stamp(before)) or end >= stamp(boundary))) or (
            phase == 'After' and (start < stamp(after) or next_event and end >= stamp(next_event))):
        row['reason'] = 'The measurement overlaps a service lifecycle boundary or the gap between invocations.'
        row['records'] = ([record for record in evidence if start <= stamp(record) <= end]
                          or [record for record in (boundary, after) if record])
        return row
    if (since is not None and start < since) or (until is not None and end > until):
        row['reason'] = 'Part of the interval lies outside the selected journal period.'
        return row
    if sample['since_boot'] or not group or not group['root'] or not group['direct']:
        row['reason'] = 'No usable direct cgroup measurements were retained for this interval.'
        return row
    loss = journal_loss(journal, stamp(expected) if expected else start, end)
    if loss:
        row.update(reason='Journal loss leaves the invocation uncertain.', records=loss[:4])
        return row
    link = association(unit, group, sample, journal, complete_search=True)
    row['records'] = link['records']
    if link['status'] not in {'Supported', 'Possible'} or link['invocation_id'] != expected_id:
        row['reason'] = link['reason']
        return row
    values = group['direct']
    if expected and start == stamp(expected):
        # The preceding cgroup counter can belong to the earlier invocation.
        values = {field: value for field, value in values.items() if field == 'memory'}
    row.update(status=link['status'], invocation_id=link['invocation_id'], reason=link['reason'], values=values)
    return row


def restart_case(candidate, readings, journal, window, complete, history, reader):
    unit, before, events, after, next_event = candidate
    boundary = next((row for kind, row in events if kind in {'stopped', 'failed', 'restart'}), None)
    problem = pair_reason(before, boundary, after, events, next_event, complete)
    pivot = boundary or (events[0][1] if events else None)
    records = [row for row in (before, pivot, after) if row]
    if not problem:
        loss = journal_loss(journal, stamp(boundary), stamp(after))
        if loss:
            problem = 'Journal loss was reported around the restart boundary.'
            records.extend(loss[:4])
    before_id = invocation(before) or invocation(boundary)
    after_id = invocation(after)
    shown, omitted, late = selected_intervals(readings, before, pivot, after, next_event)
    pair = before, pivot, after, next_event, problem
    intervals = [interval_row(unit, sample, group, phase, pair,
                              journal, window) for sample, group, phase in shown]
    accepted = {phase: [row for row in intervals if row['phase'] == phase and row['invocation_id']]
                for phase in ('Before', 'After')}
    roots = {sample['sample_index']: group['root'] for sample, group in readings if group}
    before_roots = {roots[row['sample_index']] for row in accepted['Before']}
    after_roots = {roots[row['sample_index']] for row in accepted['After']}
    mixed_roots = before_roots and after_roots and (before_roots != after_roots or len(before_roots) != 1)
    results = []
    for field, label, value_unit, floor, _, priority, check in DIRECT_METRICS:
        old = [row['values'][field] for row in accepted['Before'] if field in row['values']]
        new = [row['values'][field] for row in accepted['After'] if field in row['values']]
        if mixed_roots or len(old) < MIN_PHASE_INTERVALS or len(new) < MIN_PHASE_INTERVALS:
            continue
        reason = 'Compared the median after the restart with the earlier invocation. Scope and workload remain limited.'
        row = comparison(label, value_unit, floor, 'either', priority, check, median(new),
                         [(None, value) for value in old], minimum=MIN_PHASE_INTERVALS, identity_limit=reason)
        row.update(details={'Before invocation': before_id, 'After invocation': after_id,
                            'Before samples': str(len(old)), 'After samples': str(len(new))}, records=records)
        results.append(row)
    held = sum(row['status'] == 'Uncertain' for row in intervals)
    reason = problem or ('The service cgroup path changed across the restart.' if mixed_roots else
                         f'{len(accepted["Before"])} before, {len(accepted["After"])} after, {held} uncertain intervals.')
    if omitted:
        reason += f' {omitted} intervals outside the display limit.'
    before_start = next((row['start_us'] for row in intervals if row['phase'] == 'Before'), None)
    clean_roots = before_roots | after_roots
    root = next(iter(clean_roots)) if len(clean_roots) == 1 and not mixed_roots else None
    earlier = []
    if root and before_start is not None:
        references = [(sample, group) for sample, group in readings if interval_bounds(sample)[1] <= before_start]
        for sample, group in references[-MAX_REFERENCES:]:
            if not group or group['root'] != root:
                earlier.clear()
                continue
            earlier.append(interval_row(unit, sample, group, 'Before', pair, journal, window))
    followup_end = window.get('until_realtime_us')
    if followup_end is None:
        followup_end = max(interval_bounds(readings[-1][0])[1], max(map(stamp, journal), default=0))
    by_index = {row['sample_index']: row for row in intervals}
    followup = accepted['Before'].copy()
    for sample, group, phase in late:
        row = by_index.get(sample['sample_index']) or interval_row(unit, sample, group, phase, pair, journal, window)
        if root and group and group['root'] != root:
            row = {**row, 'invocation_id': None, 'status': 'Uncertain', 'values': {},
                   'reason': 'The recorded cgroup path differs from the reference.'}
        followup.append(row)
    assessment = recovery_assessment(unit, after, next_event, journal, complete, followup_end, followup,
                                     earlier, history, root)
    assessment['application'] = assess_application(unit, after, next_event, journal, complete, followup_end,
                                                   reader=reader, followup=assessment['journal'])
    return {**summarize(results, reason, NEXT, LIMIT), 'unit': unit, 'before_invocation': before_id,
            'after_invocation': after_id, 'restart_us': stamp(after or pivot), 'records': records,
            'invocation_intervals': intervals, 'recovery_assessment': assessment, 'invocation_metrics': [
                {key: value for key, value in row.items() if key not in {'rank', 'deviation'}}
                for row in results if not row['deviation']]}


def build(child, runner=None):
    source = child.get('atop', {})
    samples = source.get('samples', ())
    if not source.get('process_baseline') or not samples:
        return None
    hostname = samples[-1]['recorded_hostname']
    journal = journal_evidence(child, hostname)
    units = {unit for sample in samples for path in cgroup_measurements(sample) if (unit := system_unit(path))}
    first, _ = interval_bounds(samples[0])
    _, last = interval_bounds(samples[-1])
    candidates = [candidate for unit in sorted(units) for candidate in restart_candidates(unit, journal)
                  if first < stamp(candidate[3] or candidate[2][-1][1]) <= last]
    if not candidates:
        return None
    index = source.get('baseline', {}).get('sample_index')
    anchor = samples[index]['timestamp_s'] * US if type(index) is int and 0 <= index < len(samples) else samples[-1]['timestamp_s'] * US
    candidates.sort(key=lambda item: (abs(stamp(item[3] or item[2][-1][1]) - anchor), item[0]))
    by_sample = []
    for index, sample in enumerate(samples):
        prior = preceding(samples, index)
        by_sample.append((sample, service_groups(sample, prior[0] if prior else None)))
    window = child.get('inquiry_context', {}).get('requested_window', {})
    complete = complete_journal_search(child)
    history = source.get('service_resource_history', ())
    reader = targeted_reader(runner)
    cases = [restart_case(candidate, [(sample, groups.get(candidate[0])) for sample, groups in by_sample],
                          journal, window, complete, history, reader) for candidate in candidates[:MAX_CASES]]
    reason = f'{len(cases)} restart comparisons in the selected recording.'
    if len(candidates) > MAX_CASES:
        reason += ' Showing those closest to the incident interval.'
    state = ('deviations' if any(case['state'] == 'deviations' for case in cases)
             else 'no_deviations' if any(case['state'] == 'no_deviations' for case in cases) else 'insufficient')
    return {'state': state, 'limited': state != 'insufficient', 'reason': reason, 'next_check': NEXT,
            'limit': LIMIT, 'restart_cases': cases}
