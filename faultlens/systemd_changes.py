"""Interpret retained PID 1 reports about reload jobs and unit configuration."""
from collections import defaultdict
import re

from .evidence_links import Evidence, journal_rows
from .journal import INVALID_CONFIGURATION, MANAGER_RELOAD_MESSAGES, UNIT_RELOADED, UNIT_RELOADING

WINDOW_US = 300_000_000
FAILED_RESULTS = {'failed', 'timeout', 'frozen'}
COMMAND_VANISHED = "Current command vanished from the unit file, execution of the command list won't be resumed."
FATAL_CONFIGURATION = 'Unit configuration has fatal error, unit will not be started.'


def manager_records(child):
    seen = set()
    for query, records, _ in journal_rows(child, child.get('journal_records', [])):
        for index, record in enumerate(records):
            meta = record['metadata']
            if (meta['pid'], meta['uid'], meta['comm']) != ('1', '0', 'systemd'):
                continue
            row = Evidence(query, index, record)
            cursor = row.reference.get('cursor_sha256')
            if cursor and cursor in seen:
                continue
            if cursor:
                seen.add(cursor)
            yield row


def elapsed(earlier, later):
    return later.scope[1] - earlier.scope[1]


def unit_message(message, unit, text):
    return message == text or message == f'{unit}: {text}'


def interpretation(event, nearby_failures):
    """Bound generic service-failure context to the same service and boot."""
    nearby = [candidate for candidate in nearby_failures if abs(elapsed(event, candidate)) <= WINDOW_US]
    if not nearby:
        return 'No incident link', None, 'No nearby failure for this service was retained in the same boot.'
    if len(nearby) != 1 or elapsed(event, nearby[0]) == 0:
        return 'Uncertain', None, 'The retained records do not identify one ordered failure for this service.'
    failure = nearby[0]
    if elapsed(event, failure) < 0:
        return 'After failure', failure.link(), 'This report followed the same service’s failure in this boot.'
    invocation = event.record.get('unit_metadata', {}).get('INVOCATION_ID')
    failed_invocation = failure.record['unit_metadata'].get('INVOCATION_ID')
    if invocation and failed_invocation and invocation != failed_invocation:
        return 'Uncertain', failure.link(), 'The records identify different invocations of the service.'
    return 'Uncertain', failure.link(), 'The same service failed later. The retained records do not establish a causal link.'


def reload_attempt(event, attempts, results):
    fields = event.record.get('unit_metadata', {})
    job = fields.get('JOB_ID')
    invocation = fields.get('INVOCATION_ID')
    if not job:
        return None
    possible = [start for start in attempts if start.record['unit_metadata'].get('JOB_ID') == job
                and 0 <= elapsed(start, event) <= WINDOW_US]
    if len(possible) != 1 or elapsed(possible[0], event) == 0:
        return None
    start = possible[0]
    start_invocation = start.record['unit_metadata'].get('INVOCATION_ID')
    if start_invocation and invocation and start_invocation != invocation:
        return None
    if sum(result.record['unit_metadata'].get('JOB_ID') == job and
           0 <= elapsed(start, result) <= WINDOW_US for result in results) != 1:
        return None
    return start


def changes(records, failures):
    attempts, results = defaultdict(list), defaultdict(list)
    configurations, manager = [], []
    for event in records:
        fields = event.record.get('unit_metadata', {})
        unit = fields.get('UNIT', '')
        kind = event.record['metadata']['message_id']
        message = event.record.get('message') or ''
        if kind in {UNIT_RELOADING, UNIT_RELOADED} and unit.endswith('.service'):
            if fields.get('JOB_TYPE', 'reload') == 'reload' and 'JOB_TYPE' not in event.record.get('rejected_unit_metadata', []):
                collection = attempts if kind == UNIT_RELOADING else results
                collection[unit].append(event)
        elif (not unit and 'UNIT' not in event.record.get('rejected_unit_metadata', []) and
              (message in MANAGER_RELOAD_MESSAGES or re.fullmatch(r'Reloading finished in [0-9]{1,12} ms\.', message))):
            manager.append((event, 'Manager reload started' if message in MANAGER_RELOAD_MESSAGES else 'Manager reload finished'))
        elif kind == INVALID_CONFIGURATION or (unit.endswith('.service') and (
                unit_message(message, unit, COMMAND_VANISHED) or unit_message(message, unit, FATAL_CONFIGURATION))):
            configurations.append((event, unit, kind, message))

    rows = []
    paired = set()
    for unit, events in results.items():
        for event in events:
            fields = event.record['unit_metadata']
            result = fields.get('JOB_RESULT')
            start = reload_attempt(event, attempts[unit], events)
            if start:
                paired.add((start.source, start.index))
            status, failure, reason = interpretation(event, failures[unit])
            if result in FAILED_RESULTS:
                failure = None
                status = 'Supported sequence' if start else 'Reload job failed'
                reason = ('Systemd reported a failed reload job for this service.'
                          + (' Its start and result share the same job ID in this boot.' if start else
                             ' A unique ordered start report could not be matched.')
                          + ' Service availability remains unverified.')
            if result == 'done':
                completion = 'Reload job completed'
            elif result:
                completion = 'Reload job result · ' + result
            else:
                completion = 'Reload result unknown'
            rows.append(change(event, unit, 'Service reload result', completion, status, reason,
                               failure, [start.link()] if start else []))

    for unit, events in attempts.items():
        for event in events:
            if (event.source, event.index) not in paired:
                status, failure, reason = interpretation(event, failures[unit])
                rows.append(change(event, unit, 'Service reload attempted', 'Reload result unknown',
                                   status, reason, failure))

    for event, unit, kind, message in configurations:
        status, failure, reason = interpretation(event, failures[unit]) if unit.endswith('.service') else (
            'Uncertain', None, 'The manager report does not identify a service to associate with a failure.')
        if kind == INVALID_CONFIGURATION:
            title, outcome = 'Configuration diagnostic', 'Manager reported a configuration issue'
        elif unit_message(message, unit, FATAL_CONFIGURATION):
            title, outcome = 'Fatal unit configuration', 'Manager reported that the unit would not start'
            status, failure = 'Start blocked by configuration', None
            reason = 'Systemd explicitly reported a fatal unit configuration error and said the unit would not start.'
        else:
            title, outcome = 'Unit command configuration changed', 'Manager reported that the command list would not resume'
            reason = 'Systemd reported that the previous command disappeared and the command list would not resume. ' + reason
        rows.append(change(event, unit or 'systemd manager', title, outcome, status, reason, failure))

    for event, title in manager:
        rows.append(change(event, 'systemd manager', title, '', 'Uncertain',
                           'A manager reload rereads configuration. This report identifies no changed file or failed service.'))
    return rows


def change(event, component, title, outcome, status, reason, failure=None, related=()):
    fields = event.record.get('unit_metadata', {})
    return {'category': 'Systemd configuration', 'component': component, 'change': title,
            'completion': outcome, 'assessment': status, 'reason': reason,
            'boot_id': event.scope[0], 'realtime_us': event.reference['realtime_us'],
            'configuration': {key: fields[key] for key in ('CONFIG_FILE', 'CONFIG_LINE', 'JOB_ID', 'JOB_RESULT')
                              if key in fields},
            'source': event.link(), 'failure': failure, 'journal_references': list(related),
            'missing': 'The original configuration before and after the report, and its effect on service availability.'}
