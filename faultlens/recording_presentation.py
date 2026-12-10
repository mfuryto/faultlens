"""Readable retained Atop coverage and samples; no replay, attribution or new analysis."""
from datetime import datetime,timezone

from .presentation import duration,size

REASONS={
    'journal_scope_unavailable':'No usable selected journal tail was available to anchor the replay window; this does not prove that recordings are absent.',
    'ambiguous_journal_clock_mapping':'Journal wall-clock mapping varied too much to anchor replay safely. A recording was not guessed from these times.',
    'recording_collection_unavailable':'The requested recording could not be collected within the existing access, format or resource limits. The failure does not identify which condition caused it.',
    'unsupported_or_ambiguous_samples':'The recording output was unsupported or ambiguous; no successful sample prefix was retained.',
    'recording_missing':'The standard date-named recording or its directory was not found.',
    'atop_tool_missing':'The Atop replay tool is unavailable.',
    'recording_permission_denied':'Existing permissions do not allow the recording to be opened.',
    'combined_replay_limit':'The combined replay exceeded the byte or sample limit.',
    'no_usable_recording_dates':'None of the selected dates yielded usable samples.',
    'unsupported_recording_calendar':'The inquiry dates could not be mapped to supported local recording filenames.',
    'no_samples_in_window':'No usable samples were retained in the requested replay window. This does not prove the recording is empty outside that window.',
}
LIMITS=[
    'Recording host/boot identity and authenticity remain unverified; a temporal overlap is not a cause.',
    'CPU shares describe recorded intervals, not instantaneous peaks. Memory free/cache are snapshots, not MemAvailable or pressure evidence.',
    'Reported gaps can reflect clock changes, restarts or sampling semantics. No gaps does not prove continuous recording.',
    'No coverage is inferred before/after retained samples or across RESET. Readable values are rounded; exact values remain in technical details.',
]


def utc_time(value):
    try: return datetime.fromtimestamp(value,timezone.utc).isoformat()
    except (ValueError,OverflowError,OSError): return str(value)+' Unix seconds'


def baseline_view(source):
    from .recorded_baselines import evaluate

    baseline = source.get('baseline')
    if baseline is None:
        baseline = evaluate(source)
    return baseline, *baseline_labels(baseline)


def baseline_labels(baseline):
    deviations = baseline.get('deviations', [])
    if deviations:
        first = deviations[0]
        observed = first['label'] + ' ' + baseline_values(first, compact=True)
        status = first['confidence']
    elif baseline['state'] == 'no_deviations':
        observed = 'No clear deviation'
        status = 'Limited' if baseline['limited'] else 'Well supported'
    else:
        observed = 'Insufficient comparable history'
        status = 'Unverified'
    return observed, status


def baseline_values(row, *, compact=False):
    unit = row['unit']
    if 'window_us' in row or 'details' in row:
        return f"{row['current']:g} vs {row['median']:g} {unit}"
    suffix = unit if compact and unit == '%' else ' ' + unit
    return f"{row['current']:g}{suffix} vs {row['median']:g}{suffix}"


def investigation_baselines(child):
    if service := child.get('service_baseline'):
        yield 'Service baseline', service
    if resources := child.get('service_resources'):
        yield 'Service resources', resources
    recording = child.get('atop', {})
    for key, title in (('process_baseline', 'Process baseline'), ('multi_day_baseline', 'Multi-day baseline')):
        if baseline := recording.get(key):
            yield title, baseline
    if recording.get('samples'):
        baseline, _, _ = baseline_view(recording)
        yield 'Historical baseline', baseline


def invocation_window(row):
    from .investigation import utc

    return utc(row['start_us']) + ' to ' + utc(row['end_us'])


def invocation_values(row):
    from .service_resources import DIRECT_METRICS

    return [f"{label}: {row['values'][field]:g} {unit}" for field, label, unit, *_ in DIRECT_METRICS
            if field in row['values']]


def application_detail(check):
    from .investigation import utc

    detail = {'Application response': check['label'], 'Evidence': check['reason'], 'Limits': check['limit']}
    if check['coverage']:
        detail['Journal coverage'] = check['coverage']
    if check['signals']:
        detail['Observed HTTP responses (UTC)'] = [
            f"{utc(row['realtime_us'])} | {row['kind']} | HTTP {row['status']} | {row['source']}"
            for row in check['signals']]
    return detail


def recovery_detail(assessment):
    from .investigation import utc

    detail = {'Outcome': assessment['outcome'], 'Resource assessment': assessment['reason'],
              'Service journal': assessment['journal']['label'] + ' | ' + assessment['journal']['reason'],
            'Journal follow-up through (UTC)': utc(assessment['followup_until_us']),
            'Last usable resource measurement (UTC)': utc(assessment['last_resource_measurement_us']),
              'First check': assessment['next_check'], 'Limits': assessment['limit']}
    if check := assessment.get('application'):
        detail['Application response'] = check['label'] + ' | ' + check['reason']
    return detail


def recovery_trend_detail(trend):
    from .investigation import utc

    detail = {'Assessment': trend['status'], 'Evidence': trend['reason'], 'Reference': trend['reference'],
              'Before median': f"{trend['before_median']:g} {trend['unit']}", 'First check': trend['next_check']}
    if 'typical' in trend:
        detail['Typical value'] = f"{trend['typical']:g} {trend['unit']}"
        detail['Deviation threshold'] = f"{trend['band']:g} {trend['unit']}"
    if trend['dates']:
        detail['Reference dates'] = ', '.join(trend['dates'])
    for key, label in (('first_normal_us', 'First normalization observed (UTC)'),
                       ('first_return_us', 'First return observed (UTC)'), ('first_new_us', 'New deviation observed (UTC)')):
        if trend.get(key) is not None:
            detail[label] = utc(trend[key])
    if observations := trend['observations']:
        recent = observations[-12:]
        detail['After restart (UTC)'] = [
            utc(point['end_us']) + ' | ' + point['status'] +
            (f" | {point['value']:g} {trend['unit']}" if point['value'] is not None else '')
            for point in recent]
        if len(recent) < len(observations):
            detail['Display coverage'] = f'{len(recent)} most recent of {len(observations)} intervals. Original contains all readings.'
    return detail


def baseline_detail(baseline):
    detail = {'Coverage': baseline['reason'], 'First check': baseline['next_check'],
              'Limits': baseline.get('limit', 'The retained intervals cannot establish a historical comparison.')}
    if 'resource_trends' in baseline:
        return recovery_detail(baseline)
    if assessment := baseline.get('recovery_assessment'):
        detail['Recovery after restart'] = assessment['outcome']
    if 'invocation_intervals' in baseline:
        from .investigation import utc

        detail.update({'Restart report (UTC)': utc(baseline['restart_us']),
                       'Before invocation': baseline['before_invocation'] or 'Unverified',
                       'After invocation': baseline['after_invocation'] or 'Unverified'})
    if baseline.get('associations'):
        detail['Service coverage'] = [
            ' | '.join(filter(None, (row['unit'], row['status'], row['invocation_id'],
                                       row['details'].get('Cgroup comparison coverage'), row['details'].get('Reference match'),
                                       row['coverage'], row['reason'])))
            for row in baseline['associations']]
    if baseline.get('coverage_notes'):
        detail['Service coverage'] = baseline['coverage_notes']
    if baseline.get('day_coverage'):
        detail['Earlier dates'] = [baseline_day(day) for day in baseline['day_coverage']]
    if baseline.get('deviations_capped'):
        detail['Display limit'] = 'More than eight deviations were found. The highest priorities are shown.'
    return detail


def baseline_day(day):
    from .workload_baselines import INGRESS_COUNTERS

    parts = [day['date'], day['state']]
    if day.get('failed_recording_date', day['date']) != day['date']:
        parts[-1] += f" ({day['failed_recording_date']})"
    if day['state'] == 'Matched':
        parts.append(f"{day['process_match_percent']}% process-activity match")
        if 'ingress_comparison' in day and not day['ingress_comparison']:
            parts.append('No informative ingress comparison')
    for field, count in day.get('ingress_comparison', {}).items():
        parts.append(f"{INGRESS_COUNTERS[field]} {count['incident']} vs {count['reference']} before the interval")
    return ' | '.join(parts)


def recording_view(source):
    state=source['state']
    meaning=[]
    if state=='not_requested':
        observed='Historical recording not requested'
        meaning.append('Replay is optional. No missing recording or tool is inferred from an unrequested feature.')
    elif state not in {'available','partial'}:
        observed='Historical recording unavailable'
        meaning.append(REASONS.get(source.get('reason'),'The requested source did not provide a usable recording window; absence of an incident or recording is not established.'))
    else:
        observed=str(len(source['samples']))+' retained recording samples'
        coverage=source.get('coverage')
        if coverage:
            meaning.append('Reported interval coverage: '+str(len(coverage['possible_gaps']))+' possible gaps, '
                +str(coverage['overlapping_intervals'])+' overlapping intervals, '+str(coverage['reset_samples'])+' RESET samples.')
            if replay := coverage.get('replay_window'):
                covered, requested = replay['covered_seconds'], replay['requested_seconds']
                if requested > 0:
                    meaning.append(f'Retained intervals cover {duration(covered)} of {duration(requested)} in the replay window.')
                latest = replay['latest_usable_sample_s']
                if latest is not None:
                    meaning.append('Latest usable sample (UTC): ' + utc_time(latest) + '.')
        else:
            meaning.append('Interval coverage was not established; no continuous history is inferred.')
        if state=='partial':
            meaning.append('Recording coverage is partial. Inspect the date results below.')
        meaning.append('Host/boot identity remains unverified.')
        if source.get('correlation_limit_reached'):
            meaning.append('The temporal-overlap reference limit was reached; the displayed relationships are not a complete list.')
    for recording in source.get('recordings',[]):
        reason=recording['reason']
        result=REASONS.get(reason,'Replay was unavailable.') if reason else str(recording['samples_retained'])+' additional samples retained.'
        meaning.append(recording['date']+' | '+result)
    if source.get('window_clipped'):
        meaning.append('The inquiry exceeds the two-hour replay limit. Only the displayed portion was examined.')
    if 'recording_date' in source and 'recordings' not in source:
        meaning.append('Requested recording filename date: '+source['recording_date']+'. This selects a recording, not a verified event date or boot identity.')
    if 'window_start_s' in source and 'window_end_s' in source:
        meaning.append('Requested replay window (UTC): '+utc_time(source['window_start_s'])+' to '+utc_time(source['window_end_s'])+'. This is not an incident boundary.')
    baseline_summary = {}
    if source.get('samples'):
        baseline, comparison, confidence = baseline_view(source)
        baseline_summary = {'Historical comparison': comparison+' · '+confidence,
                            'First historical check': baseline['next_check']}
    return {'Observed':observed, **baseline_summary, 'What it means':meaning,'What you can do':[
        'Review the requested recording date, window and coverage in technical details before relating samples to a symptom.',
        'Use existing recording and access settings. This view never installs a recorder or changes retention.'],
        'Evidence limits':list(LIMITS),'Technical details':source}


def sample_label(sample):
    timestamp=utc_time(sample['timestamp_s'])
    return ('Sample '+str(sample['sample_index'])+' | '+timestamp+' | '+duration(sample['interval_s'])
            +(' | RESET aggregate' if sample['since_boot'] else ' recorded interval')
            +(' | '+sample['recording_date'] if sample.get('recording_date') else ''))


def sample_measurements(sample):
    values=[]
    for key,label in (('cpu_execution_percent','CPU execution'),('cpu_iowait_percent','CPU iowait'),
                      ('cpu_steal_percent','CPU steal'),('cpu_busy_percent','Legacy CPU busy (includes steal)')):
        value=sample.get(key)
        values.append(label+': '+('Not comparable' if sample['since_boot'] or value is None else f'{value:.2f}%'))
    for key,label in (('memory_total_bytes','Total RAM'),('memory_free_bytes','Free RAM snapshot'),
                      ('memory_cache_bytes','Cache snapshot'),('swap_used_bytes','Swap used snapshot'),
                      ('swap_total_bytes','Total swap')):
        value=sample.get(key)
        values.append(label+': '+('Not available' if value is None else size(value)))
    return values


def sample_view(sample):
    meaning=['CPU execution excludes idle, iowait and steal; legacy busy includes steal. Iowait is not disk utilization, and steal does not prove provider contention.',
             'Memory/cache/swap describe the sample end, not necessarily the event time. Swap use alone does not establish current pressure.']
    if sample['since_boot']:
        meaning.insert(0,'This RESET aggregate is not a comparable recorded interval. No interval CPU percentage is inferred.')
    return {'Observed':sample_label(sample),'Recorded host':sample.get('recorded_hostname','Not retained'),
            'Measurements':sample_measurements(sample),'What it means':meaning,
            'What you can do':['Compare retained adjacent samples and original source lines before attributing a workload change or cause.'],
            'Evidence limits':list(LIMITS),'Technical details':sample}
