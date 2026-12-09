"""Correlate retained container lifecycle events with explicit systemd service evidence."""
from collections import defaultdict
import json

from .evidence_links import Evidence, journal_rows
from .journal import (CLOCK_MAPPING_TOLERANCE_US, CONTAINER_ID, CONTAINER_NAME, PODMAN_EXECUTABLES,
                      entries, evidence_record, unique_object)

WINDOW_US = 60_000_000
DOCKER_LIMIT = 256
PODMAN_BOOTS = 7
RUNTIME_UNITS = {'docker.service', 'containerd.service', 'podman.service', 'podman-restart.service',
                 'podman-auto-update.service', 'podman-clean-transient.service'}
ACTIONS = {'start': 'Container started', 'stop': 'Container stopped', 'restart': 'Container restart reported',
           'die': 'Container exited', 'died': 'Container exited'}


def service(unit):
    return unit.endswith('.service') and unit not in RUNTIME_UNITS and not unit.startswith('user@')


def event_row(runtime, action, identity, name, stamp, source, boot=None):
    return {'category': runtime+' container', 'change': ACTIONS[action], 'container_id': identity,
            'component': name or identity, 'runtime': runtime, 'action': action, 'realtime_us': stamp,
            'boot_id': boot, 'source': source, 'failure': None, 'assessment': 'Uncertain',
            'missing': 'Evidence of why the container action occurred and whether it affected service availability.'}


def podman_event(record):
    container = record.get('container_fields', {})
    return (record['metadata']['transport'] == 'journal' and record['metadata']['comm'] == 'podman'
            and container.get('_EXE') in PODMAN_EXECUTABLES and container.get('PODMAN_TYPE') == 'container'
            and container.get('PODMAN_EVENT') in {'start', 'stop', 'restart', 'died'}
            and bool(container.get('PODMAN_ID')))


def podman_rows(records, failure_scopes):
    rows = []
    for boot, source in records.items():
        for index, record in enumerate(source):
            container = record['container_fields']
            action = container['PODMAN_EVENT']
            evidence = Evidence('podman_events', index, record)
            row = event_row('Podman', action, container['PODMAN_ID'], container.get('PODMAN_NAME'),
                            evidence.reference['realtime_us'], evidence.link(), boot)
            unit_fields = record.get('unit_metadata', {})
            unit = unit_fields.get('_SYSTEMD_UNIT', '')
            invocation = unit_fields.get('_SYSTEMD_INVOCATION_ID')
            if service(unit):
                row['service'] = unit
            if not service(unit) or not invocation:
                row['reason'] = 'The Podman report lacks a specific system service and invocation identity.'
            else:
                candidates = [item for item in failure_scopes.get(boot, {}).get(unit, ())
                              if abs(item.scope[1]-evidence.scope[1]) <= WINDOW_US]
                if not candidates:
                    row['reason'] = 'No nearby failure of the reporting service was retained in this boot.'
                else:
                    matching = [item for item in candidates
                                if item.record['unit_metadata'].get('INVOCATION_ID') == invocation]
                    if len(matching) != 1 or matching[0].scope[1] == evidence.scope[1]:
                        row['reason'] = 'The service failures do not identify one ordered occurrence in the Podman invocation.'
                    else:
                        failure = matching[0]
                        row['failure'] = failure.link()
                        row['assessment'] = 'Supported sequence' if evidence.scope[1] < failure.scope[1] else 'After failure'
                        row['reason'] = ('Podman and systemd reported this container action and service failure '
                                         'in the same boot, service and invocation.')
            rows.append(row)
    return rows


def docker_rows(text, since, until):
    rows = []
    seen = set()
    lines = text.splitlines()
    if len(lines) > DOCKER_LIMIT:
        raise ValueError('Docker retention limit exceeded')
    for line in lines:
        record = json.loads(line, object_pairs_hook=unique_object)
        if not isinstance(record, dict) or set(record) != {'Type', 'Action', 'ID', 'Name', 'TimeNano'}:
            raise ValueError('Unsupported Docker event')
        identity, action, nanoseconds, name = (record[key] for key in ('ID', 'Action', 'TimeNano', 'Name'))
        if (record['Type'] != 'container' or not isinstance(action, str) or action not in {'start', 'stop', 'restart', 'die'}
                or not isinstance(identity, str) or not CONTAINER_ID.fullmatch(identity)
                or type(nanoseconds) is not int or not since <= nanoseconds // 1000 <= until):
            raise ValueError('Invalid Docker event identity, action or window')
        key = identity, action, nanoseconds
        if key not in seen:
            seen.add(key)
            source = {'endpoint': '/run/docker.sock', 'action': action, 'time_nano': nanoseconds,
                      'container_id': identity}
            rows.append(event_row('Docker', action, identity,
                                  name if isinstance(name, str) and CONTAINER_NAME.fullmatch(name) else None,
                                  nanoseconds // 1000, source))
    return rows


def docker_witnesses(investigations):
    witnesses = defaultdict(list)
    for child in investigations:
        seen = set()
        for query, records, _ in journal_rows(child, child.get('journal_records', [])):
            for index, record in enumerate(records):
                identity = record.get('container_fields', {}).get('CONTAINER_ID_FULL')
                fields = record.get('unit_metadata', {})
                unit = fields.get('_SYSTEMD_UNIT', '')
                invocation = fields.get('_SYSTEMD_INVOCATION_ID')
                if not identity or not service(unit) or not invocation:
                    continue
                item = Evidence(query, index, record)
                cursor = item.reference.get('cursor_sha256')
                if cursor and cursor in seen:
                    continue
                if cursor:
                    seen.add(cursor)
                witnesses[identity].append((item, unit, invocation))
    return witnesses


def same_clock(first, second):
    return abs((second.reference['realtime_us']-first.reference['realtime_us']) -
               (second.scope[1]-first.scope[1])) <= CLOCK_MAPPING_TOLERANCE_US


def relate_docker(rows, investigations, failure_scopes):
    witnesses = docker_witnesses(investigations)
    anchors = {child['selected_boot']['boot_id']: [
        Evidence('main', index, record) for index, record in enumerate(child.get('journal_records', []))]
        for child in investigations}
    for row in rows:
        stamp = row['realtime_us']
        row['reason'] = 'No service invocation reported the same full Docker container ID near this event.'
        nearby = [(item, unit, invocation) for item, unit, invocation in witnesses.get(row['container_id'], ())
                  if abs(item.reference['realtime_us']-stamp) <= WINDOW_US]
        scopes = {(item.scope[0], unit, invocation) for item, unit, invocation in nearby}
        if len(scopes) != 1:
            if scopes:
                row['reason'] = 'Multiple boots, services or invocations reported this Docker ID near the event.'
            continue
        boot, unit, invocation = next(iter(scopes))
        row['service'] = unit
        witness = min((item for item, _, _ in nearby), key=lambda item: abs(item.reference['realtime_us']-stamp))
        row['journal_references'] = [witness.link()]
        candidates = [failure for failure in failure_scopes.get(boot, {}).get(unit, ())
                      if failure.record['unit_metadata'].get('INVOCATION_ID') == invocation
                      and 0 < failure.reference['realtime_us']-stamp <= WINDOW_US
                      and witness.scope[1] < failure.scope[1] and same_clock(witness, failure)]
        row['reason'] = 'A service journal record names this Docker ID, but a unique ordered failure in the same invocation is unverified.'
        if len(candidates) != 1:
            continue
        failure = candidates[0]
        row['failure'] = failure.link()
        prior = [item for item in anchors[boot] if 0 < stamp-item.reference['realtime_us'] <= WINDOW_US
                 and item.scope[1] < failure.scope[1] and same_clock(item, failure)]
        anchor = max(prior, key=lambda item: item.reference['realtime_us'], default=None)
        if anchor is None or any(
                anchor.reference['realtime_us'] <= item.reference['realtime_us'] <= failure.reference['realtime_us']
                for other, records in anchors.items() if other != boot for item in records):
            row['reason'] = 'The container ID and service match, but the Docker event cannot be placed in one retained journal boot.'
            continue
        row['journal_references'].insert(0, anchor.link())
        row['assessment'] = 'Supported sequence'
        row['reason'] = ('A service journal record identifies this full Docker ID and matches the failure by '
                         'unit and invocation. Consistent journal timestamps bracket the earlier Docker event.')


def coverage_reason(result):
    if result is None:
        return 'No source reader'
    if result.state == 'completed':
        return 'Source query failed'
    return result.state


def collect(report, runner, since, until, failure_scopes):
    # The dedicated Podman journal query has the same boot and receipt-time filters as Investigate.
    from .workflows import partition

    records = {}
    coverage = dict.fromkeys(('Podman journal', 'Docker engine'), 'No bounded wall-clock window')
    if since is None or until is None:
        return [], records, coverage
    rows = []
    podman = getattr(runner, 'read_podman_events', None)
    if podman:
        boot_id = report['boot_filter']['resolved']
        result = podman(since, until, boot_id=boot_id, system=report['journal_scope']['requested'] == 'system')
        grouped, meta = partition(result, since, until, boot_id)
        if meta['state'] == 'available':
            rejected = 0
            for boot in sorted(grouped)[:PODMAN_BOOTS]:
                journal, _, _ = entries(grouped[boot], boot)
                retained = [item for entry in journal if podman_event(item := evidence_record(entry))]
                rejected += len(journal)-len(retained)
                if retained:
                    records[boot] = retained
            coverage['Podman journal'] = (f'Partial · query limit or {rejected} unsupported records'
                if meta['record_limit_reached'] or len(grouped) > PODMAN_BOOTS or rejected else
                'Events retained' if records else 'No supported events retained')
        else:
            coverage['Podman journal'] = ('Invalid journal response' if meta['parse_state'] == 'invalid'
                                          else coverage_reason(result))
    else:
        coverage['Podman journal'] = coverage_reason(None)
    if not records:
        for child in report['investigations']:
            retained = [record for record in child.get('journal_records', ())
                        if since <= record['reference']['realtime_us'] <= until and podman_event(record)]
            if retained:
                records[child['selected_boot']['boot_id']] = retained
        if records:
            coverage['Podman journal'] += ' · using retained journal tail'
    rows.extend(podman_rows(records, failure_scopes))

    docker = getattr(runner, 'read_docker_events', None)
    result = docker(since, until) if docker else None
    if result and result.state == 'completed' and result.returncode == 0:
        try:
            events = docker_rows(result.stdout, since, until)
            relate_docker(events, report['investigations'], failure_scopes)
            rows.extend(events)
            coverage['Docker engine'] = 'Events retained · recent engine buffer only' if events else 'No events retained in engine buffer'
        except (ValueError, RecursionError):
            coverage['Docker engine'] = 'Invalid or unsupported event response'
    else:
        coverage['Docker engine'] = coverage_reason(result)
    return rows, records, coverage
