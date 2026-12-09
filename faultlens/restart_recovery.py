"""Assess recorded service recovery and resource recurrence after a restart."""

from statistics import median

from .journal import CLOCK_MAPPING_TOLERANCE_US, JOURNAL_DROPPED, JOURNAL_MISSED
from .recorded_baselines import MIN_DAYS, MIN_INTERVALS, typical_band
from .service_resources import DIRECT_METRICS, manager_event, successful_start

LIMIT = ('Recovery describes recorded resource readings and service reports during the selected follow-up. '
         'Application functionality, request handling and sustained availability remain unverified.')
MIN_RUN = 2
MAX_REFERENCES = 12


def receipt(record):
    return record['reference']['realtime_us']


def manager_id(record):
    return record.get('unit_metadata', {}).get('INVOCATION_ID') if record else None


def journal_followup(unit, start, next_event, journal, complete, end):
    def assessment(state, label, reason, records=()):
        return {'state': state, 'label': label, 'reason': reason, 'records': list(records)[:8]}

    if not start:
        return assessment('uncertain', 'Start unverified', 'No successful start report was retained after the restart schedule.')
    identity = manager_id(start)
    if not identity:
        return assessment('uncertain', 'Invocation unverified', 'The successful start lacks a usable invocation ID.', [start])
    low = receipt(start)
    high = min(end, receipt(next_event)) if next_event is not None else end
    anchor = start['reference']
    clock_offset = low - anchor['monotonic_us']
    if next_event and (receipt(next_event) <= low
                       or next_event['reference']['monotonic_us'] <= anchor['monotonic_us']):
        return assessment('uncertain', 'Journal order uncertain', 'The start and next lifecycle report have ambiguous order.',
                          [start, next_event])
    records = [row for row in journal if low < receipt(row) <= high]
    events = [(manager_event(unit, row), row) for row in records]
    failures = [row for kind, row in events if kind == 'failed' and manager_id(row) == identity
                and 'JOB_RESULT' not in row.get('rejected_unit_metadata', ())
                and row.get('unit_metadata', {}).get('JOB_RESULT') != 'done']
    ordered = [row for row in failures if row['reference']['monotonic_us'] > anchor['monotonic_us']
               and abs(receipt(row) - row['reference']['monotonic_us'] - clock_offset) <= CLOCK_MAPPING_TOLERANCE_US]
    if ordered:
        return assessment('failed', 'Failure reported again',
                          'Systemd reported a later failure for the restarted invocation.', [start, *ordered])
    if failures:
        return assessment('uncertain', 'Journal order uncertain', 'A failure report could not be ordered reliably after the start.',
                          [start, *failures])
    losses = [row for row in records if row['metadata']['transport'] == 'driver'
              and row['metadata']['message_id'] in {JOURNAL_DROPPED, JOURNAL_MISSED}]
    if not complete or losses:
        return assessment('uncertain', 'Journal coverage incomplete',
                          'The journal was incomplete or reported loss during follow-up.', [start, *losses])
    transitions = [row for kind, row in events if kind and not successful_start(kind, row)]
    if transitions:
        return assessment('interrupted', 'Later lifecycle change',
                          'The unit reported a later lifecycle change. Sustained recovery is uncertain.',
                          [start, *transitions])
    if next_event and receipt(next_event) <= end:
        return assessment('interrupted', 'Another start reported',
                          'A later start limits the evidence for the restarted invocation.', [start, next_event])
    errors = []
    for row in records:
        fields, meta = row.get('unit_metadata', {}), row['metadata']
        if (fields.get('_SYSTEMD_UNIT') == unit and fields.get('_SYSTEMD_INVOCATION_ID') == identity
                and meta['pid'] != '1' and meta['priority'] in {'0', '1', '2', '3'}):
            errors.append(row)
    if errors:
        return assessment('errors', 'Service errors retained',
                          'The restarted invocation logged errors. The impact on application functionality is uncertain.',
                          [start, *errors])
    return assessment('started', 'Start reported',
                      'The retained follow-up has a successful manager start and no later matching failure report.', [start])


def normal_reference(unit, root, field, history, earlier):
    matched, timed = [], []
    for day, groups in history:
        group = groups.get(unit, {})
        value = group.get('direct', {}).get(field)
        if group.get('root') == root and value is not None:
            (timed if day.get('cgroup_time_only') else matched).append((day['date'], value))
    if len(matched) >= MIN_DAYS:
        return [value for _, value in matched], [date for date, _ in matched], 'Matched workload dates'
    local = []
    for row in reversed(earlier[-MAX_REFERENCES:]):
        if not row['invocation_id'] or field not in row['values']:
            break
        if local and row['end_us'] != local[-1]['start_us']:
            break
        local.append(row)
    if len(local) >= MIN_INTERVALS:
        return [row['values'][field] for row in local], [], 'Earlier clean intervals; workload unverified'
    aligned = [*matched, *timed]
    if len(aligned) >= MIN_DAYS:
        return [value for _, value in aligned], [date for date, _ in aligned], 'Time and day type; workload unverified'
    return [], [], 'Independent resource baseline unavailable'


def direction(value, center, band, mode):
    if value - center >= band:
        return 'High'
    if mode == 'either' and center - value >= band:
        return 'Low'
    return 'Within baseline'


def after_points(field, intervals, *, center=None, band=None, mode=None):
    points = []
    for row in intervals:
        value = row['values'].get(field) if row['invocation_id'] else None
        if value is None:
            status = 'Uncertain'
        elif center is None:
            status = 'Unclassified'
        else:
            status = direction(value, center, band, mode)
        points.append({'start_us': row['start_us'], 'end_us': row['end_us'], 'status': status, 'value': value})
    return points


def after_trend(field, center, band, mode, original, intervals):
    points = after_points(field, intervals, center=center, band=band, mode=mode)
    last = None
    normal_run = abnormal_run = 0
    first_normal = first_return = None
    for row in points:
        status = row['status']
        if last != row['start_us']:
            normal_run = abnormal_run = 0
        normal_run = normal_run + 1 if status == 'Within baseline' else 0
        abnormal_run = abnormal_run + 1 if status == original else 0
        if normal_run >= MIN_RUN and first_normal is None:
            first_normal = row['end_us']
        if first_normal is not None and status == original and first_return is None:
            first_return = row['end_us']
        last = row['end_us']
    if first_return is not None:
        status, reason = 'Returned', 'The original deviation was observed after at least two consecutive readings within baseline.'
    elif normal_run >= MIN_RUN:
        status, reason = 'Normalized', 'The latest consecutive comparable readings were within baseline.'
    elif abnormal_run >= MIN_RUN:
        status, reason = 'Still deviating', 'The latest consecutive comparable readings show the original deviation.'
    else:
        changed_direction = any(point['status'] in {'High', 'Low'} and point['status'] != original for point in points)
        status = 'Uncertain'
        reason = ('A different deviation was observed after the restart.' if changed_direction else
                  'The follow-up is too short, mixed or incomplete to establish a trend.')
    return {'status': status, 'reason': reason, 'observations': points,
            'first_normal_us': first_normal, 'first_return_us': first_return}


def recovery_assessment(unit, start, next_event, journal, complete, end, intervals, earlier, history, root):
    followup = journal_followup(unit, start, next_event, journal, complete, end)
    before = [row for row in intervals if row['phase'] == 'Before' and row['invocation_id']]
    after = [row for row in intervals if row['phase'] == 'After']
    trends = []
    if root and len(before) >= MIN_RUN:
        for field, label, unit_label, floor, mode, _, check in DIRECT_METRICS:
            initial = [row['values'][field] for row in before if field in row['values']]
            if len(initial) < MIN_RUN:
                continue
            reference, dates, basis = normal_reference(unit, root, field, history, earlier)
            row = {'measure': label, 'unit': unit_label, 'before_median': round(median(initial), 2),
                   'reference_count': len(reference), 'dates': dates, 'reference': basis, 'confidence': 'Limited',
                   'next_check': check, 'observations': []}
            if not reference:
                row.update(status='Uncertain', reason='No independent normal range was established for this metric.',
                           observations=after_points(field, after))
            else:
                center, band = typical_band(reference, floor)
                initial_direction = direction(median(initial), center, band, mode)
                row.update(typical=round(center, 2), band=round(band, 2), initial_direction=initial_direction)
                if initial_direction == 'Within baseline':
                    points = after_points(field, after, center=center, band=band, mode=mode)
                    excursion = next((point for point in points if point['status'] in {'High', 'Low'}), None)
                    if excursion:
                        row.update(status='New deviation',
                                   reason='The earlier median was within baseline. A deviation was observed after the restart.',
                                   first_new_us=excursion['end_us'], observations=points)
                    else:
                        row.update(status='No initial deviation',
                                   reason='The earlier invocation median was within the independent baseline.', observations=points)
                else:
                    row.update(after_trend(field, center, band, mode, initial_direction, after))
            trends.append(row)

    deviations = [row for row in trends if row.get('initial_direction') in {'High', 'Low'}]
    returning = next((row for row in deviations if row['status'] == 'Returned'), None)
    continuing = next((row for row in deviations if row['status'] == 'Still deviating'), None)
    new = next((row for row in trends if row['status'] == 'New deviation'), None)
    if followup['state'] == 'failed':
        outcome, reason = 'Service failed again', followup['reason']
        check = 'Open the later failure and check the job result, invocation and surrounding service messages.'
    elif returning or continuing:
        example = returning or continuing
        outcome = 'Resource deviation returned' if returning else 'Resource deviation persisted'
        reason = example['measure'] + ': ' + example['reason']
        check = example['next_check']
    elif new:
        outcome, reason = 'New resource deviation observed', new['measure'] + ': ' + new['reason']
        check = new['next_check']
    elif deviations and all(row['status'] == 'Normalized' for row in deviations) and followup['state'] == 'started':
        outcome, reason = 'Resources normalized', 'The established deviations returned to baseline in retained measurements.'
        check = 'Verify the affected application operation and check the service logs for later errors.'
    else:
        outcome = 'Recovery uncertain'
        if followup['state'] != 'started':
            reason = followup['reason']
        elif trends and all(row['status'] == 'No initial deviation' for row in trends):
            reason = 'No initial deviation was established against the independent reference.'
        else:
            reason = 'A normal reference or enough clean follow-up readings is missing.'
        check = 'Review journal coverage and obtain a later resource measurement and application check.'
    last_measurement = max((row['end_us'] for row in after if row['values']), default=None)
    observed_until = min(end, receipt(next_event)) if next_event else end
    return {'outcome': outcome, 'reason': reason, 'next_check': check, 'limit': LIMIT,
            'resource_trends': trends, 'journal': followup, 'followup_until_us': observed_until if start else None,
            'last_resource_measurement_us': last_measurement}
