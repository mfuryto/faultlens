"""Read historical Linux md events from the retained incident journal."""
from collections import defaultdict
import re

from .evidence_links import journal_rows
from .investigation import excerpt, utc
from .journal import entries, evidence_record
from .raid_disk_history import (BEFORE_US as HEALTH_WINDOW_US, CURRENT_SCOPE, assess as assess_health_reports, report as health_report,
                                smartd_observation, smartd_sender)
from .raid_identity import History, kernel_observation
from .raid_identity_archive import links as archived_links, load as load_archive
from .raid_recording_status import member_recording_gap
from .storage_association import BLOCK_ERROR, DEVICE_NAME

ARRAY_NAME = r'md(?:[0-9]{1,10}|_[A-Za-z0-9_.-]{1,60})'
DISABLED = re.compile(rf'md/raid[0-9]*:(?P<array>{ARRAY_NAME}): Disk failure on '
                      rf'(?P<member>{DEVICE_NAME}), disabling device\.'
                      r'(?:\nmd/raid[0-9]*:(?P=array): Operation continuing on [0-9]+ devices\.)?')
SCRUB_START = re.compile(rf'md: (?:data-)?(check|repair) of RAID array ({ARRAY_NAME})')
SCRUB_END = re.compile(rf'md: ({ARRAY_NAME}): (?:data-)?(check|repair) (done|interrupted)\.')
START = re.compile(rf'md: (recovery|resync) of RAID array ({ARRAY_NAME})')
STOPPED = re.compile(rf'md: ({ARRAY_NAME}) stopped\.')
TITLES = {'member_disabled': 'Member disabled', 'recovery_started': 'Rebuild started or resumed',
          'resync_started': 'Resync started or resumed'}
for action in ('check', 'repair'):
    for outcome in ('started', 'done', 'interrupted'):
        TITLES[action + '_' + outcome] = 'Consistency ' + action + ' ' + outcome
DISK_WINDOW_US = 120_000_000
REBUILD_WINDOW_US = 600_000_000
MAX_EVENTS = 64
MAX_EVIDENCE = 4
SCOPE = ('RAID events come from the selected boot and time range. Separate saved disk measurements can '
         'precede that range. Current membership and the cause of a member loss remain unverified.')


def classify(record):
    if not record['analysis_text_available']:
        return None
    if signal := health_report(record):
        return signal
    if record['metadata']['transport'] != 'kernel':
        return None
    message = record['message'].removesuffix('\n')
    if match := DISABLED.fullmatch(message):
        return 'member_disabled', match['array'], match['member']
    if match := SCRUB_START.fullmatch(message):
        return match[1] + '_started', match[2], None
    if match := SCRUB_END.fullmatch(message):
        return match[2] + '_' + match[3], match[1], None
    if match := START.fullmatch(message):
        return match[1] + '_started', match[2], None
    if match := STOPPED.fullmatch(message):
        return 'array_stopped', match[1], None
    if match := BLOCK_ERROR.match(message):
        return 'io_error', None, match[1]
    return None


def boot_records(sources):
    """Use one copy per cursor. Conflicting copies cannot establish evidence."""
    retained = {}
    conflicts = set()
    for source, records in sources:
        for record in records:
            classification = classify(record)
            ref = record['reference']
            cursor = ref.get('cursor_sha256')
            metadata = record['metadata']
            payload = (ref['monotonic_us'], ref['realtime_us'], record['message'], metadata['transport'],
                       metadata.get('kernel_device'), metadata['comm'], metadata['uid'], metadata['pid'],
                       metadata.get('runtime_executable'), metadata.get('udev_sysname'),
                       tuple(metadata.get('udev_devlinks', ())))
            observed = smartd_observation(record) if record['analysis_text_available'] else None
            sysname = metadata.get('udev_sysname')
            kernel_ids = kernel_observation(record, sysname) if sysname else []
            if cursor is None and classification is None and observed is None and not kernel_ids:
                continue
            key = cursor or payload
            if key in retained:
                if payload != retained[key][0]:
                    conflicts.add(key)
                continue
            is_smartd = smartd_sender(metadata)
            evidence = {'source': source, 'reference': ref, 'message': excerpt(record['message'], 512),
                        'block_id': metadata.get('kernel_device'), 'smartd': is_smartd,
                        'smartd_pid': metadata['pid'] if is_smartd else None}
            retained[key] = (payload, classification, evidence, observed, sysname, kernel_ids)
    accepted = []
    identities = History()
    for key, (_, classification, evidence, observed, sysname, kernel_ids) in retained.items():
        if key in conflicts:
            continue
        if observed:
            name, identity = observed
            identities.add(name, evidence, [identity])
        if kernel_ids and (not classification or classification[2] in {None, sysname}):
            identities.add(sysname, evidence, kernel_ids)
        if classification:
            accepted.append((classification, evidence))
    return sorted(accepted, key=lambda row: stamp(row[1])), identities, bool(conflicts)


def stamp(evidence):
    return evidence['reference']['monotonic_us']


def disk_link(member, disabled, errors, identities):
    when = stamp(disabled)
    nearby = [row for row in errors[member] if when - DISK_WINDOW_US <= stamp(row) <= when]
    eligible = [row for row in nearby if identities.compare(member, disabled, member, row)[0]
                not in {'different', 'uncertain'}]
    if not eligible and nearby:
        return 'Uncertain', 'Earlier I/O reports were left unassigned because disk identity changed or was interrupted.', []
    if not eligible:
        return 'Unknown', 'No block I/O error naming this member was retained in the two minutes before it was disabled.', []
    nearby = eligible
    if len({row['block_id'] for row in nearby if row['block_id']}) > 1:
        return 'Uncertain', 'Nearby I/O reports use the same name with conflicting block-device IDs.', nearby
    if all(stamp(row) == when for row in nearby):
        return 'Uncertain', 'The I/O error and member disable share a journal timestamp. Their order is unknown.', nearby
    return 'Possible', ('A preceding block I/O error names this member. The md report supplies a device name, '
                        'so this is a boot-local match and the physical cause remains unknown.'), nearby


def rebuild_link(start, history, errors, identities):
    when = stamp(start)
    boundary = max((stamp(row) for kind, _, row in history
                    if kind in {'array_stopped', 'recovery_started'} and stamp(row) <= when), default=-1)
    candidates = [(member, row) for kind, member, row in history if kind == 'member_disabled'
                  and stamp(row) > boundary and when - REBUILD_WINDOW_US <= stamp(row) <= when]
    if not candidates:
        return 'Unknown', ('No eligible member disable was retained within ten minutes and after any '
                           'recorded array stop or earlier rebuild.'), [], [], None
    if (len({member for member, _ in candidates}) > 1 or any(stamp(row) == when for _, row in candidates)
            or any(identities.compare(member, candidates[-1][1], member, row)[0] in {'different', 'uncertain'}
                   for member, row in candidates[:-1])):
        return 'Uncertain', ('The array has competing member reports, conflicting disk identities or tied timestamps. '
                             'The rebuild report does not identify a member.'), [row for _, row in candidates], [], None
    member, disabled = candidates[-1]
    status, reason, evidence = disk_link(member, disabled, errors, identities)
    return status, ('The same array name reported a member disable before the rebuild. '
                    'The rebuild report does not identify the replacement or why it started. ' + reason), [disabled], evidence, member


def event_journal_gaps(kind, member, reference, status, health, *, coverage, since_us, incomplete):
    checks = []
    if kind == 'recovery_started' and not member and status == 'Unknown':
        checks.append(('an earlier member disable', REBUILD_WINDOW_US))
    if member and status == 'Unknown':
        checks.append(('preceding block I/O errors', DISK_WINDOW_US))
    if member and health['status'] == 'Unknown':
        checks.append(('preceding SMART/NVMe reports', HEALTH_WINDOW_US))
    if not checks:
        return []
    gaps = []
    if coverage.get('state') != 'available' or coverage.get('record_limit_reached') or incomplete:
        gaps.append({'source': 'journal', 'reason': 'The broader RAID journal search was incomplete or unavailable.',
                     'effect': 'The journal could not fully check for ' + ' or '.join(subject for subject, _ in checks) + '.'})
    outside = [subject for subject, lookback in checks if since_us is not None
               and since_us > reference['realtime_us'] - min(reference['monotonic_us'], lookback)]
    if outside:
        gaps.append({'source': 'journal', 'reason': 'The selected period starts inside the preceding evidence window.',
                     'effect': 'Earlier records could help check for ' + ' or '.join(outside) + '.'})
    return gaps


def boot_events(records, identities, archived, archive_status, *, boot_id, coverage, since_us, incomplete):
    errors = defaultdict(list)
    by_array = defaultdict(list)
    warnings = []
    recorded_members = defaultdict(list)
    for observation in archived:
        if observation['boot_id'] == boot_id:
            recorded_members[observation['array'], observation['member']].append(observation)
    for (kind, array, member), evidence in records:
        if kind == 'io_error':
            errors[member].append(evidence)
        elif kind == 'health_error':
            warnings.append((array, member, evidence))
        else:
            by_array[array].append((kind, member, evidence))
    for array, history in by_array.items():
        for kind, member, evidence in history:
            if kind not in TITLES:
                continue
            disables = []
            historical_member = member
            if kind == 'member_disabled':
                status, reason, linked = disk_link(member, evidence, errors, identities)
            elif kind == 'recovery_started':
                others = [row for row in history if row[2] is not evidence]
                status, reason, disables, linked, historical_member = rebuild_link(evidence, others, errors, identities)
            elif kind.startswith(('check_', 'repair_')):
                reason = 'The kernel reported a consistency operation. Its mismatch count and data integrity are unverified.'
                if kind.endswith('_interrupted'):
                    reason = 'The operation was interrupted. A later successful full check is unverified.'
                status, linked = 'Unknown', []
            else:
                status, reason, linked = 'Unknown', 'A resync may run for reasons unrelated to disk failure.', []
            member_event = disables[0] if historical_member and disables else evidence
            identity = identities.at(historical_member, member_event) if historical_member else None
            stopped = max((stamp(row) for kind, _, row in history
                           if kind == 'array_stopped' and stamp(row) <= stamp(member_event)), default=None)
            archive_link = archived_links(archived, array, historical_member, member_event['reference'],
                                          identity, stopped_at=stopped)
            health = assess_health_reports(historical_member, member_event, warnings, identities, limit=MAX_EVIDENCE)
            coverage_gaps = event_journal_gaps(kind, historical_member, member_event['reference'], status, health,
                                              coverage=coverage, since_us=since_us, incomplete=incomplete)
            if identity and identity['status'] == 'Unknown':
                if recording_gap := member_recording_gap(recorded_members[array, historical_member],
                        member_event['reference'], archive_status['state'], stopped_at=stopped):
                    coverage_gaps.append(recording_gap)
            if disables and historical_member:
                health['reason'] = 'These reports concern the earlier member disable. ' + health['reason']
            yield {'event': kind, 'array': array, 'member': member, 'raid_report': evidence,
                   'historical_identity': identity, 'archived_identity': archive_link,
                   'historical_health': {**health, 'member': historical_member},
                   'coverage_gaps': coverage_gaps,
                   'disk_link': {'status': status, 'reason': reason, 'member_disables': disables[-MAX_EVIDENCE:],
                                 'io_errors': linked[-MAX_EVIDENCE:],
                                 'evidence_truncated': max(len(linked), len(disables)) > MAX_EVIDENCE}}


def build(data, captured, runner, *, now_us, storage_inputs=None):
    from .raid_recording_status import collect as recording_status
    from .raid_health_trend import attach

    archived, archive_status = load_archive()
    events = []
    conflicts = False
    unreadable = False
    for child in data['investigations']:
        boot_id = child['selected_boot']['boot_id']
        sources = [(source, records) for source, records, _ in journal_rows(child, child['journal_records'])
                   if source in {'main', 'kernel_warnings'}]
        raw, _, unsupported = entries(captured.get(boot_id, ''), boot_id)
        captured_records = [evidence_record(entry) for entry in raw]
        accepted = [record for record in captured_records if record['metadata']['transport'] == 'kernel'
                    or smartd_sender(record['metadata'])]
        boot_unreadable = bool(unsupported or len(accepted) != len(captured_records)
                               or child['unsupported_messages']
                               or any(query['unsupported_messages_in_response'] for query in
                                      child.get('event_search', {}).get('queries', [])
                                      if query['query'] == 'kernel_warnings'))
        unreadable |= boot_unreadable
        sources.append(('raid_events', accepted))
        records, identities, disagreement = boot_records(sources)
        if storage_inputs is not None:
            storage_inputs[boot_id] = accepted, identities
        conflicts |= disagreement
        events.extend(boot_events(records, identities, archived, archive_status, boot_id=boot_id,
                                  coverage=data['query_coverage'].get('raid_events', {}),
                                  since_us=data['requested_window']['since_realtime_us'],
                                  incomplete=boot_unreadable or disagreement))
    coverage = {name: data['query_coverage'].get(name, {'state': 'not_requested'})
                for name in ('tail', 'kernel_warnings', 'raid_events')}
    gaps = [name.replace('_', ' ') + ' coverage is incomplete.' for name, source in coverage.items()
            if source['state'] != 'available' or source['record_limit_reached']]
    if data['scope_limit_reached']:
        gaps.append('Some boot scopes were outside the interpretation limit.')
    if conflicts:
        gaps.append('Conflicting copies of journal records were excluded.')
    if unreadable:
        gaps.append('Some journal records could not be checked as RAID or disk-health evidence.')
    if len(events) > MAX_EVENTS:
        gaps.append('Only the most recent RAID events by journal receipt time are shown.')
        events = sorted(events, key=lambda row: row['raid_report']['reference']['realtime_us'])[-MAX_EVENTS:]
    events.sort(key=lambda row: (row['raid_report']['reference']['boot_id'], stamp(row['raid_report'])))
    measurement_scope = attach(events, now_us)
    return {'state': 'partial' if gaps else 'available', 'events': events, 'scope': SCOPE,
            'disk_measurement_scope': measurement_scope,
            'identity_archive': archive_status,
            'identity_recording': recording_status(runner, data, archived, archive_status, now_us=now_us),
            'current_device_health': {'state': 'not_requested', 'scope': CURRENT_SCOPE},
            'coverage': coverage, 'gaps': gaps}


def event_cells(row):
    evidence = row['raid_report']
    device = row['array'] + (' / ' + row['member'] if row['member'] else '')
    health = row.get('historical_health', {})
    status = row['disk_link']['status']
    if health.get('status') in {'Supported', 'Possible', 'Uncertain'}:
        status = f"{status} · SMART/NVMe {health['status']}"
    trend = row.get('pre_failure_health')
    if trend and trend['trend'] != 'Unknown':
        status = f"{trend['trend']} ({trend['confidence']}) | I/O {status}"
    return (utc(evidence['reference']['realtime_us']), device, TITLES[row['event']], status)


def coverage_lines(row):
    lines = []
    for gap in row.get('coverage_gaps', []):
        label = 'Journal' if gap['source'] == 'journal' else 'Identity recording'
        text = f"{label} | {gap['reason']} {gap['effect']}"
        if observations := gap.get('nearby_saves_us'):
            text += ' Nearest retained observations ' + ' / '.join(map(utc, observations)) + '.'
        lines.append(text)
    return lines


def coverage_detail(history):
    from .raid_recording_status import detail as recording_detail

    view = {'Evidence scope': history['scope'],
            'Journal coverage gaps': history['gaps'] or ['No source gap flagged. Journal completeness remains unknown.']}
    if scope := history.get('disk_measurement_scope'):
        view['Saved disk measurements'] = scope
    if recording := history.get('identity_recording'):
        view.update(recording_detail(recording))
    elif archive := history.get('identity_archive'):
        view['Archive'] = archive['reason']
    return view


def detail(row):
    from .raid_health_trend import detail as trend_detail

    trend = row.get('pre_failure_health')
    dependency = row['disk_link']
    evidence = row['raid_report']
    historical = row.get('historical_health')
    identity = row.get('historical_identity')
    archive = row.get('archived_identity')
    gaps = coverage_lines(row)

    def message(item):
        return utc(item['reference']['realtime_us']) + ' | ' + item['message']

    def saved(item):
        identifiers = ' / '.join(item['identifiers'][key] for key in ('wwn', 'serial') if key in item['identifiers'])
        return (f"{utc(item['realtime_us'])} | {item['array']} / {item['member']} | {identifiers}"
                f" | boot {item['boot_id']}" + (f" | {item['match']}" if 'match' in item else ''))

    measurements = trend_detail(trend) if trend else {}
    if assessment := row.get('storage_assessment'):
        from .storage_incidents import explanation
        measurements['Other possible explanations'] = explanation(assessment)
    if row['event'].startswith(('check_', 'repair_')):
        measurements['First check'] = 'Look for a later completion in this boot and inspect the current mismatch count separately.'
    measurements.setdefault('First check', 'Review the named member and nearby disk or controller reports in the same boot.')
    return {'Event': TITLES[row['event']], 'Array': row['array'], 'Member': row['member'] or 'Not reported',
            **measurements,
            'Journal receipt (UTC)': utc(evidence['reference']['realtime_us']), 'Boot ID': evidence['reference']['boot_id'],
            'Related disk error': dependency['status'], 'What it means': dependency['reason'],
            **({'Data coverage': gaps} if gaps else {}),
            'RAID report': message(evidence), 'Earlier member reports': [message(item) for item in dependency['member_disables']],
            'Block I/O reports': [message(item) for item in dependency['io_errors']],
            **({'Historical disk identity': identity['status'],
                'Recorded identifiers': [f'{label} {identity["identifiers"][key]}' for key, label in
                                         (('wwn', 'WWN'), ('serial', 'Serial')) if key in identity['identifiers']],
                'Identity evidence': [message(item) for item in identity['evidence']]} if identity else {}),
            **({'Saved disk identity link': archive['status'], 'Archive assessment': archive['reason'],
                'Nearby saved binding': saved(archive['event_observation']) if archive['event_observation'] else None,
                'Other saved names and boots': [saved(item) for item in archive['related_observations']]} if archive else {}),
            **({'Historical SMART/NVMe link': historical['status'], 'Historical evidence assessment': historical['reason'],
                'Historical SMART/NVMe reports': [item['kind'] + ' | ' + message(item) for item in historical['reports']],
                **({'Reports excluded by disk identity': historical['identity_excluded_count']}
                   if historical.get('identity_excluded_count') else {}),
                'Current device health': 'Not checked in this investigation. ' + CURRENT_SCOPE} if historical else {})}
