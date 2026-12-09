"""Verify reported HTTP responses for the selected service invocation."""

import json
import re

MAX_SIGNALS = 8
MAX_UNIT_READS = 3
METHOD = re.compile(r'[A-Z]{1,12}\Z')
ROUTES = {'/ready': 'readiness', '/readyz': 'readiness', '/health': 'health', '/healthz': 'health',
          '/live': 'liveness', '/livez': 'liveness'}
LIMIT = ('A journal response describes the recorded endpoint at that time. Proxy observations cover the responding '
         'proxy endpoint. External reachability, the original failing operation and sustained application health remain unverified.')


def response_signal(method, status, path, source):
    if (not isinstance(method, str) or not METHOD.fullmatch(method) or type(status) is not int
            or not 200 <= status <= 599):
        return None
    kind = (ROUTES.get(path.partition('?')[0], 'request')
            if isinstance(path, str) and method in {'GET', 'HEAD'} else 'request')
    return {'kind': kind, 'status': status, 'source': source}


def structured_response(item):
    """Read only the method, response code and health route category."""
    if item.get('HTTP_ROLE') != 'server':
        return None
    code = item.get('HTTP_RESPONSE_STATUS_CODE')
    if isinstance(code, str) and re.fullmatch(r'[2-5][0-9]{2}', code):
        code = int(code)
    return response_signal(item.get('HTTP_REQUEST_METHOD'), code, item.get('HTTP_ROUTE'), 'Structured service journal')


def logged_response(record):
    if signal := record.get('http_response'):
        return signal
    meta = record['metadata']
    text = record['message']
    if (meta['comm'] != 'caddy' or not record['analysis_text_available']
            or not isinstance(text, str) or not text.lstrip().startswith('{')):
        return None
    from .journal import bounded_structure, reject_constant, unique_object

    try:
        value = json.loads(text, object_pairs_hook=unique_object, parse_constant=reject_constant)
        bounded_structure(value)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, dict):
        return None
    logger, request = value.get('logger'), value.get('request')
    if (not isinstance(logger, str) or (logger != 'http.log.access' and not logger.startswith('http.log.access.'))
            or value.get('msg') != 'handled request' or not isinstance(request, dict)):
        return None
    return response_signal(request.get('method'), value.get('status'), request.get('uri'), 'Caddy access log')


def response_records(unit, start, end, records, *, next_event=None):
    from .journal import CLOCK_MAPPING_TOLERANCE_US

    identity = start.get('unit_metadata', {}).get('INVOCATION_ID')
    anchor = start['reference']
    hostname = start.get('reported_hostname')
    if not identity or not hostname:
        return [], False
    valid, uncertain = {}, False
    for record in records:
        fields = record.get('unit_metadata', {})
        ref = record['reference']
        stamp = ref['realtime_us']
        if (fields.get('_SYSTEMD_UNIT') != unit or fields.get('_SYSTEMD_INVOCATION_ID') != identity
                or ref['boot_id'] != anchor['boot_id'] or record.get('reported_hostname') != hostname
                or not anchor['realtime_us'] < stamp <= end or record['metadata']['pid'] in {'', '0', '1'}
                or not ref.get('cursor_sha256')):
            continue
        signal = logged_response(record)
        if signal is None:
            continue
        elapsed = stamp - anchor['realtime_us']
        monotonic = ref['monotonic_us'] - anchor['monotonic_us']
        if (monotonic <= 0 or abs(elapsed - monotonic) > CLOCK_MAPPING_TOLERANCE_US
                or (next_event and ref['monotonic_us'] >= next_event['reference']['monotonic_us'])):
            uncertain = True
            continue
        valid.setdefault(ref['cursor_sha256'], ({**signal, 'realtime_us': stamp, 'monotonic_us': ref['monotonic_us']},
                                                record))
    return sorted(valid.values(), key=lambda item: item[0]['monotonic_us']), uncertain


def assess_application(unit, start, next_event, journal, complete, end, *, reader=None, followup=None):
    probe_target = {'unit': unit}

    def result(state, label, reason, *, signals=(), records=(), coverage=''):
        return {'state': state, 'label': label, 'reason': reason, 'limit': LIMIT,
                'signals': list(signals), 'records': list(records), 'coverage': coverage,
                'probe_target': probe_target}

    if not start or not start.get('unit_metadata', {}).get('INVOCATION_ID'):
        return result('unverified', 'Unverified', 'No successful start with an invocation ID was retained.')
    from .journal import CLOCK_MAPPING_TOLERANCE_US
    from .service_resources import manager_event

    anchor = start['reference']
    tied = [row for row in journal if manager_event(unit, row)
            and row['reference']['boot_id'] == anchor['boot_id']
            and row.get('reported_hostname') == start.get('reported_hostname')
            and row['reference']['cursor_sha256'] != anchor['cursor_sha256']
            and (row['reference']['monotonic_us'] == anchor['monotonic_us']
                 or row['reference']['realtime_us'] == anchor['realtime_us'])]
    if tied:
        return result('uncertain', 'Uncertain', 'Lifecycle reports share the restart timestamp.',
                      records=[start, *tied[:MAX_SIGNALS - 1]])
    if next_event:
        boundary = next_event['reference']
        elapsed = boundary['realtime_us'] - anchor['realtime_us']
        monotonic = boundary['monotonic_us'] - anchor['monotonic_us']
        if elapsed <= 0 or monotonic <= 0 or abs(elapsed - monotonic) > CLOCK_MAPPING_TOLERANCE_US:
            return result('uncertain', 'Uncertain', 'Journal order is ambiguous after the restart.', records=[start, next_event])
        end = min(end, boundary['realtime_us'] - 1)
    probe_target = {'unit': unit, 'boot_id': anchor['boot_id'],
                    'invocation_id': start['unit_metadata']['INVOCATION_ID']}
    if end <= anchor['realtime_us']:
        return result('unverified', 'Unverified', 'No journal follow-up period was retained for this invocation.')
    pairs, uncertain = response_records(unit, start, end, journal, next_event=next_event)
    coverage = 'Retained investigation journal.' if complete else 'Investigation journal coverage is incomplete.'
    if reader is not None and (not pairs or not complete):
        extra, note = reader(unit, anchor['boot_id'], anchor['realtime_us'] + 1, end)
        coverage += ' ' + note
        if extra:
            pairs, uncertain = response_records(unit, start, end, [*journal, *extra], next_event=next_event)
    if followup and followup['state'] == 'uncertain':
        coverage += ' ' + followup['reason']
    if not pairs:
        reason = ('An HTTP report could not be placed reliably in the restarted invocation.' if uncertain else
                  'No completed HTTP response was retained for this invocation. A manager start is readiness evidence only.')
        return result('uncertain' if uncertain else 'unverified', 'Uncertain' if uncertain else 'Unverified',
                      reason, coverage=coverage)

    latest, tied = {}, set()
    for signal, record in pairs:
        kind = signal['kind']
        previous = latest.get(kind)
        if previous and previous[0]['monotonic_us'] == signal['monotonic_us']:
            if previous[0]['status'] != signal['status']:
                tied.add(kind)
        else:
            tied.discard(kind)
        latest[kind] = signal, record
    # Preserve each channel's current result even when the service logs many requests.
    highlighted = {item[1]['reference']['cursor_sha256']: item for item in latest.values()}
    for item in reversed(pairs):
        if len(highlighted) >= MAX_SIGNALS:
            break
        highlighted.setdefault(item[1]['reference']['cursor_sha256'], item)
    shown = sorted(highlighted.values(), key=lambda item: item[0]['monotonic_us'])
    evidence = {'signals': [item[0] for item in shown], 'records': [item[1] for item in shown], 'coverage': coverage}
    good = [item for kind, item in latest.items() if kind != 'liveness' and item[0]['status'] < 300]
    errors = [item for item in latest.values() if item[0]['status'] >= 500]
    if uncertain or tied or (good and errors):
        return result('mixed', 'Response observed; health uncertain',
                      'Retained responses disagree or their order is uncertain.', **evidence)
    if followup and followup['state'] in {'failed', 'interrupted'}:
        return result('interrupted', 'Response before lifecycle change',
                      'The invocation returned HTTP responses before a later manager failure or lifecycle change.', **evidence)
    if errors:
        return result('error', 'HTTP error response', 'The service returned an HTTP 5xx response during follow-up.', **evidence)
    if any(item[0]['kind'] in {'readiness', 'health'} for item in good):
        return result('health_response', 'Health endpoint responded',
                      'A retained health or readiness endpoint response reported HTTP 2xx.', **evidence)
    if good:
        return result('response', 'Application response observed',
                      'A completed server request reported HTTP 2xx during the restarted invocation.', **evidence)
    return result('limited', 'Response observed; health uncertain',
                  'The service responded with a redirect, rejection or liveness-only signal.', **evidence)


def targeted_reader(runner):
    """Reuse the service reader for a fixed unit and the selected boot/window."""
    read = getattr(runner, 'read_service_journal', None)
    if read is None:
        return None
    remaining = MAX_UNIT_READS

    def load(unit, boot, start, end):
        from .commands import validate_service_unit
        from .service import records

        nonlocal remaining
        if not remaining:
            return [], 'Targeted service journal read limit reached.'
        try:
            validate_service_unit(unit)
        except ValueError:
            return [], 'The unit identifier is unsupported by the targeted reader.'
        remaining -= 1
        try:
            result = read(unit, since_us=start, until_us=end, boot_id=boot)
        except (OSError, ValueError):
            return [], 'Targeted service journal unavailable.'
        if result.state != 'completed' or result.returncode != 0:
            return [], 'Targeted service journal unavailable.'
        try:
            retained, capped, unsupported = records(result.stdout, unit, since_us=start, until_us=end, boot_id=boot)
        except (ValueError, TypeError, RecursionError):
            return [], 'Targeted service journal contained invalid or unexpected records.'
        if capped or unsupported:
            return retained, 'Targeted service journal coverage is incomplete.'
        return retained, 'Targeted service journal read for this invocation window.'

    return load
