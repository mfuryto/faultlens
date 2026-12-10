"""Retain and corroborate sequenced Docker lifecycle events in the system journal."""
from collections import defaultdict
from dataclasses import dataclass
import hashlib
import json
import os
import re
import time

from . import docker_network_history as history
from .commands import CommandRunner
from .http_identity import valid_invocation
from .journal import CURSOR, MAX_REALTIME_US, reject_constant, timestamp, unique_object

UNIT = 'faultlens-docker-event-journal.service'
PREFIX = 'FAULTLENS_DOCKER_EVENT '
DELIVERY_US = 2_000_000
MAX_ENDPOINTS = 8


def forward(out, runner=None):
    runner = runner if runner is not None else CommandRunner()
    try:
        with runner.stream_docker_network_events(lifecycle=True) as stream:
            for sequence, line in enumerate(stream, 1):
                row = json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant)
                event, = history.event_rows(
                    [tuple(row[key] for key in ('TimeNano', 'Type', 'Action', 'ID', 'Container'))],
                    0, time.time_ns() // 1000)
                print(PREFIX + json.dumps({'sequence': sequence, 'event': event}, separators=(',', ':')), file=out, flush=True)
                if event[2] in {'connect', 'start'}:
                    inventory = capture_assignment(runner, event)
                    if inventory:
                        print(PREFIX + json.dumps({'sequence': sequence, **inventory}, separators=(',', ':')),
                              file=out, flush=True)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return 1
    return 1  # Let systemd start a fresh invocation after a disconnected stream.


def capture_assignment(runner, event):
    sample, _ = history.collect(runner, None)
    if sample is None or event not in sample.events:
        return None
    endpoints = sorted(history.event_endpoints(sample, event))
    if endpoints:
        return {'observed_us': sample.observed_us, 'observed_monotonic_us': sample.monotonic_us,
                'assignments': endpoints[:MAX_ENDPOINTS]}
    return None


def record(item, boot, uid):
    if (item.get('_BOOT_ID') != boot or item.get('_SYSTEMD_USER_UNIT') != UNIT
            or item.get('_UID') != uid or item.get('_TRANSPORT') != 'stdout'
            or not isinstance(item.get('_EXE'), str) or not re.fullmatch(r'/(?:usr/)?bin/python3(?:\.[0-9]{1,2})?', item['_EXE'])
            or any(key in item for key in ('CONTAINER_ID', 'CONTAINER_ID_FULL', 'CONTAINER_PARTIAL_MESSAGE'))):
        raise ValueError('Unverified Docker journal sender')
    invocation, cursor, message = (item.get(key) for key in ('_SYSTEMD_INVOCATION_ID', '__CURSOR', 'MESSAGE'))
    if (not valid_invocation(invocation) or not isinstance(cursor, str) or not CURSOR.fullmatch(cursor)
            or not isinstance(message, str) or len(message) > 4096 or not message.startswith(PREFIX)):
        raise ValueError('Unverified Docker journal invocation or payload')
    ref = {'source': 'systemd-journal', 'boot_id': boot,
           'realtime_us': timestamp(item.get('__REALTIME_TIMESTAMP'), MAX_REALTIME_US),
           'monotonic_us': timestamp(item.get('__MONOTONIC_TIMESTAMP'), MAX_REALTIME_US),
           'cursor_sha256': hashlib.sha256(cursor.encode()).hexdigest(), 'cursor': cursor}
    payload = json.loads(message[len(PREFIX):], object_pairs_hook=unique_object, parse_constant=reject_constant)
    if not isinstance(payload, dict) or type(payload.get('sequence')) is not int or not 0 < payload['sequence'] < 2**63:
        raise ValueError('Invalid Docker journal sequence')
    return invocation, payload.pop('sequence'), payload, ref


def lifecycle(payload, ref):
    if set(payload) != {'event'}:
        raise ValueError('Invalid Docker lifecycle event')
    receipt = ref['realtime_us']
    event, = history.event_rows([payload['event']], max(0, receipt-DELIVERY_US), receipt)
    occurred = event[0] // 1000
    mono = ref['monotonic_us'] - (receipt - occurred)
    if not 0 <= mono <= occurred:
        raise ValueError('Invalid Docker journal clock')
    return event, mono, ref


@dataclass
class IPObservation:
    sample: history.NetworkHistory
    reference: dict


def ip_observation(payload, ref, trigger):
    if set(payload) != {'observed_us', 'observed_monotonic_us', 'assignments'}:
        raise ValueError('Invalid Docker journal inventory')
    stamp, mono, rows = (payload[key] for key in ('observed_us', 'observed_monotonic_us', 'assignments'))
    event, event_mono, _ = trigger
    when, _, action, resource, member = event
    if (action not in {'connect', 'start'} or type(stamp) is not int or type(mono) is not int
            or not 0 <= event_mono <= mono <= ref['monotonic_us']
            or not when//1000 <= stamp <= ref['realtime_us'] <= stamp+DELIVERY_US
            or abs((stamp-mono)-(ref['realtime_us']-ref['monotonic_us'])) > DELIVERY_US
            or not isinstance(rows, list) or not 0 < len(rows) <= MAX_ENDPOINTS):
        raise ValueError('Invalid Docker inventory timing')
    owners = {}
    for ip, container, network, endpoint, joined in rows:
        if (history.address(ip) != ip or not all(map(history.identifier, (container, network, endpoint)))
                or (ip, network) in owners
                or type(joined) is not int or not 0 < joined <= when
                or (action == 'connect' and (container, network, joined) != (member, resource, when))
                or (action == 'start' and container != resource)):
            raise ValueError('Invalid Docker endpoint assignment')
        # Keep each address as a narrow witness. An inventory of one container cannot bridge unrelated event streams.
        connection = (joined, 'network', 'connect', network, container)
        owners[ip, network] = IPObservation(history.NetworkHistory(ref['boot_id'], stamp, mono,
                                   {ip: [(container, network, endpoint)]}, set(), [connection], joined // 1000), ref)
    return owners.values()


def segments(partitions, coverage, *, uid=None):
    """Return sequenced lifecycle witnesses and separately verified address observations."""
    uid = str(os.geteuid()) if uid is None else str(uid)
    witnesses, references, inventory = [], {}, []
    invalid, breaks = 0, 0
    for boot, raw in partitions.items():
        sessions = defaultdict(dict)
        assignments = {}
        conflicts = set()
        for line in raw.splitlines():
            try:
                invocation, sequence, payload, ref = record(
                    json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant), boot, uid)
                if 'assignments' in payload:
                    key = invocation, sequence
                    if key in assignments:
                        conflicts.add(invocation)
                    assignments[key] = payload, ref
                    continue
                row = lifecycle(payload, ref)
                if sequence in sessions[invocation] and sessions[invocation][sequence] != row:
                    conflicts.add(invocation)
                sessions[invocation][sequence] = row
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                invalid += 1
        for invocation, rows in sessions.items():
            if invocation in conflicts:
                invalid += len(rows)
                continue
            segment = []
            last_seq = None
            for sequence, (event, mono, ref) in sorted(rows.items()):
                if segment and (sequence != last_seq + 1 or event[0] <= segment[-1][0][0] or mono < segment[-1][1]
                                or abs((event[0]-segment[-1][0][0])//1000 - (mono-segment[-1][1])) > DELIVERY_US):
                    witnesses.append(witness(boot, segment))
                    segment = []
                    breaks += 1
                segment.append((event, mono))
                references.setdefault((boot, event), ref)
                last_seq = sequence
            if segment:
                witnesses.append(witness(boot, segment))
        for (invocation, sequence), (payload, ref) in assignments.items():
            trigger = sessions.get(invocation, {}).get(sequence)
            try:
                if invocation in conflicts or trigger is None:
                    raise ValueError('Docker inventory has no verified trigger')
                inventory.extend(ip_observation(payload, ref, trigger))
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                invalid += 1
    state = dict(coverage, witnesses=len(witnesses), ip_observations=len(inventory),
                 rejected_records=invalid, sequence_gaps=breaks)
    return witnesses, references, inventory, state


def witness(boot, segment):
    event, mono = segment[-1]
    return history.NetworkHistory(boot, event[0] // 1000, mono, {}, set(), [row for row, _ in segment],
                                  segment[0][0][0] // 1000)
