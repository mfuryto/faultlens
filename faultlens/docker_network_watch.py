"""Capture Docker endpoints promptly on a bounded, local live event feed."""
from collections import deque
import fcntl
import json
import os
import signal
import time

from . import docker_network_archive as archive, docker_network_history as history
from .commands import CommandRunner
from .http_identity import boot_identity
from .journal import BOOT_ID, CLOCK_MAPPING_TOLERANCE_US, MAX_REALTIME_US, reject_constant, unique_object
from .linux import LinuxSources
from .local_storage import private_directory, read_private, replace_private

WATCH_FILE = 'docker-network-watch.json'
MAX_RECORDS = 512
MAX_BYTES = 262144
EVENTS = {('network', 'connect'), ('network', 'disconnect'), ('container', 'start'), ('container', 'die')}
MEANING = {
    'opened': 'Listening for Docker events from this point',
    'interrupted': 'Docker event stream was interrupted; events may be missing',
    'stopped': 'Docker event watcher stopped',
    'captured': 'Docker event observation saved',
    'missing_ip': 'Docker connect was seen, but the endpoint IP could not be confirmed at capture time',
    'capture_failed': 'A Docker event was seen, but its observation could not be saved',
    'recovered': 'A Docker event recovered on reconnect has a confirmed IP assignment',
    'replay_missing_ip': 'A recovered Docker event has no confirmed historical IP assignment',
    'replay_covered': 'Docker event replay reached the last observed event before the interruption',
    'replay_checked': 'Checked archived and retained Docker events for this interval',
    'replay_gap': 'Docker event replay could not establish continuous coverage across the interruption',
}
BASE_FIELDS = {'boot_id', 'realtime_us', 'status', 'container_id'}
MAX_REPLAY_EVENTS = 256
MAX_REPLAY_GAPS = 64


def read_notes(directory):
    try:
        rows = json.loads(read_private(directory, WATCH_FILE, MAX_BYTES), object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
    except FileNotFoundError:
        return []
    if not isinstance(rows, list) or len(rows) > MAX_RECORDS:
        raise ValueError('Invalid Docker watcher history')
    for row in rows:
        if (not isinstance(row, dict) or not BASE_FIELDS <= set(row)
                or set(row)-BASE_FIELDS-{'event', 'monotonic_us', 'until_realtime_us'}
                or not isinstance(row['boot_id'], str) or not BOOT_ID.fullmatch(row['boot_id'])
                or type(row['realtime_us']) is not int or not 0 < row['realtime_us'] <= MAX_REALTIME_US
                or row['status'] not in MEANING
                or (row['container_id'] is not None and not history.identifier(row['container_id']))):
            raise ValueError('Invalid Docker watcher observation')
        if 'event' in row:
            event = row['event']
            if not isinstance(event, list) or len(event) != 5 or not isinstance(event[0], int) or (
                    event[0] // 1000 != row['realtime_us'] or not history.event_rows([event], 0, MAX_REALTIME_US)
                    or (event[1], event[2]) not in EVENTS):
                raise ValueError('Invalid Docker watcher checkpoint')
        if 'monotonic_us' in row and (
                type(row['monotonic_us']) is not int or not 0 <= row['monotonic_us'] <= row['realtime_us']):
            raise ValueError('Invalid Docker watcher clock')
        if row['status'] in {'replay_covered', 'replay_checked', 'replay_gap'} or 'until_realtime_us' in row:
            end = row.get('until_realtime_us')
            if type(end) is not int or not row['realtime_us'] <= end <= MAX_REALTIME_US:
                raise ValueError('Invalid Docker replay window')
    return rows


def load_notes():
    try:
        directory = private_directory(archive.DockerArchive().base, 'faultlens')
        try:
            rows = read_notes(directory)
        finally:
            os.close(directory)
        return rows, 'Available' if rows else 'Missing'
    except FileNotFoundError:
        return [], 'Missing'
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return [], 'Unavailable'


def append_notes(store, notes):
    directory = private_directory(store.base, 'faultlens', create=True)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rows = [*read_notes(directory), *notes][-MAX_RECORDS:]
        newest = max(row['realtime_us'] for row in rows)
        kept = [row for row in rows if row['realtime_us'] >= newest - archive.RETENTION_US]
        replace_private(directory, WATCH_FILE, json.dumps(kept, separators=(',', ':')).encode())
    finally:
        os.close(directory)


def retry_write(write):
    # Keep the captured inventory in memory while a timer write holds the archive lock.
    for delay in (0.05, 0.15, 0.3):
        try:
            return write()
        except BlockingIOError:
            time.sleep(delay)
    return write()


def parse_event(line, now_us):
    row = json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant)
    keys = ('TimeNano', 'Type', 'Action', 'ID', 'Container')
    if not isinstance(row, dict) or set(row) != set(keys):
        raise ValueError('Unsupported Docker event record')
    event, = history.event_rows([tuple(row[key] for key in keys)], 0, now_us)
    if (event[1], event[2]) not in EVENTS:
        raise ValueError('Unsupported Docker live event')
    return event


def capture(runner, sources, store, boot, event):
    stamp, kind, action, resource, member = event
    container = member if kind == 'network' else resource
    sample, _ = history.collect(runner, sources)
    if sample is None or sample.boot != boot or event not in sample.events:
        return 'capture_failed', container
    if action in {'start', 'connect'}:
        if not confirms_open(sample, event):
            return ('missing_ip' if action == 'connect' else None), container
    try:
        retry_write(lambda: store.append(sample))
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return 'capture_failed', container
    return 'captured', container


def confirms_open(sample, event):
    return any(history.event_endpoints(sample, event))


def closes_assignment(sample, saved, event, *, span=None):
    stamp, kind, _, resource, member = event
    container = member if kind == 'network' else resource
    at = stamp // 1000 - 1
    ref = {**sample.reference, 'realtime_us': at, 'monotonic_us': sample.monotonic_us - (sample.observed_us - at)}
    before = max((row for row in saved if row.observed_us <= at and archive.aligned(row, ref)),
                 key=lambda row: row.observed_us, default=None)
    if before is None:
        return False
    if span is not None:
        before = archive.evidence_view((span,), before)
    for ip, owners in before.owners.items():
        if len(owners) == 1 and owners[0][0] == container and (kind != 'network' or owners[0][1] == resource):
            lease = archive.bridge(before, sample, ip, ref)
            if lease.get('container_id') == container and lease.get('release_realtime_us') == stamp // 1000:
                return True
    return False


def archived_open(saved, current, event):
    stamp = event[0] // 1000
    ref = {**current.reference, 'realtime_us': stamp,
           'monotonic_us': current.monotonic_us - (current.observed_us - stamp)}
    return any(row.observed_us >= stamp and archive.aligned(row, ref) and event in row.events
               and confirms_open(row, event) for row in saved)


def replay_windows(window, spans, checkpoint, since):
    start, cutoff = window['realtime_us'], window['until_realtime_us']
    cursor = since
    gaps = [(start, since)] if since > start else []
    previous = None
    for span in spans:
        first, last = max(since, span.start), span.end
        if last < since or first >= cutoff:
            continue
        if first > cursor:
            gaps.append((cursor, first))
        elif previous is not None:
            # Wall-time overlap between unlinked buffers does not establish event continuity.
            gaps.append((first, min(cursor, last, cutoff)))
        elif not checkpoint or tuple(checkpoint['event']) not in span.events:
            gaps.append((since, since))
        cursor = max(cursor, min(cutoff, last))
        previous = span
    if cursor < cutoff:
        gaps.append((cursor, cutoff))
    if not gaps:
        return [{**window, 'status': 'replay_covered'}]
    combined = []
    for first, last in sorted(gaps):
        if combined and first <= combined[-1][1]:
            combined[-1] = (combined[-1][0], max(last, combined[-1][1]))
        else:
            combined.append((first, last))
    if len(combined) > MAX_REPLAY_GAPS:
        kept = combined[-(MAX_REPLAY_GAPS-1):]
        combined = [(combined[0][0], combined[-MAX_REPLAY_GAPS][1]), *kept]
    return [{**window, 'status': 'replay_checked'}, *(
        {**window, 'realtime_us': first, 'until_realtime_us': last} for first, last in combined)]


def backfill(runner, sources, store, boot, cutoff, mono, previous):
    """Recover bounded events from the current buffer and durable overlapping slices."""
    if not previous:
        return []
    prior = previous[-1]
    lower = max(1, cutoff - mono, cutoff - archive.RETENTION_US)
    checkpoint = next((row for row in reversed(previous) if row['boot_id'] == boot and row.get('event') and 'monotonic_us' in row
                       and row['status'] in {'captured', 'missing_ip', 'capture_failed'}), None)
    start = min(cutoff, (checkpoint or prior)['realtime_us'])
    if prior['boot_id'] != boot:
        start = max(min(cutoff, cutoff - mono), start)
    since = max(lower, start)
    base = {'boot_id': boot, 'container_id': None}
    window = {**base, 'status': 'replay_gap', 'realtime_us': start, 'until_realtime_us': cutoff}
    if prior['boot_id'] != boot or since >= cutoff:
        return [window]
    offset = cutoff - mono
    if checkpoint and abs(offset - (start - checkpoint['monotonic_us'])) > CLOCK_MAPPING_TOLERANCE_US:
        return [window]
    try:
        saved = store.load()
    except FileNotFoundError:
        saved = []
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return [window]
    sample, _ = history.collect(runner, sources)
    ref = {'boot_id': boot, 'realtime_us': cutoff, 'monotonic_us': mono}
    if sample and (sample.observed_us < cutoff or not archive.aligned(sample, ref)):
        return [window]
    spans = archive.event_spans(saved + ([sample] if sample else []), ref)
    windows = replay_windows(window, spans, checkpoint if since == start else None, since)
    known = {tuple(row['event']) for row in previous if row['boot_id'] == boot and row.get('event')
             and row['status'] in {'captured', 'recovered'}}
    candidates = sorted((event, index) for index, span in enumerate(spans) for event in span.events
                        if since*1000 <= event[0] < cutoff*1000 and event[1:3] in EVENTS and event not in known)
    if len(candidates) > MAX_REPLAY_EVENTS:
        windows.append({**window, 'until_realtime_us': candidates[-MAX_REPLAY_EVENTS][0][0] // 1000})
    notes = []
    views = {}
    for event, index in candidates[-MAX_REPLAY_EVENTS:]:
        span = spans[index]
        if index not in views:
            views[index] = span.at(span.samples[-1])
        latest = views[index]
        stamp, kind, action, resource, member = event
        confirmed = ((confirms_open(latest, event) or archived_open(span.samples, latest, event))
                     if action in {'connect', 'start'} else closes_assignment(latest, saved, event, span=span))
        # A start can precede network visibility or belong to a container without an endpoint.
        if action == 'start' and not confirmed:
            continue
        status = 'recovered' if confirmed else 'replay_missing_ip'
        notes.append({**base, 'realtime_us': stamp // 1000, 'container_id': member if kind == 'network' else resource,
                      'status': status, 'event': event})
    if sample and any(row['status'] == 'recovered' for row in notes):
        try:
            retry_write(lambda: store.append(sample))
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            notes = [{**row, 'status': 'capture_failed'} if row['status'] == 'recovered' else row for row in notes]
    # The live subscription begins at cutoff, so earlier events need no in-memory dedup.
    return [*notes, *windows]


def run(out, *, runner=None, sources=None):
    runner = CommandRunner() if runner is None else runner
    sources = LinuxSources() if sources is None else sources
    boot = boot_identity(sources)
    if boot is None:
        print('Cannot identify the current boot for the Docker event watcher.', file=out)
        return 1
    store = archive.DockerArchive()

    def note(status, stamp=None, container=None, **extra):
        row = {'boot_id': boot, 'realtime_us': history.capture_clock()[0] if stamp is None else stamp,
               'status': status, 'container_id': container, **extra}
        retry_write(lambda: append_notes(store, [row]))

    recent = deque(maxlen=history.DOCKER_LIMIT)
    ended = 'interrupted'
    try:
        previous, _ = load_notes()
        cutoff, cutoff_mono = history.capture_clock()
        with runner.stream_docker_network_events(since_us=cutoff) as stream:
            replay = backfill(runner, sources, store, boot, cutoff, cutoff_mono, previous)
            if replay:
                retry_write(lambda: append_notes(store, replay))
            note('opened', cutoff)
            for line in stream:
                now, mono = history.capture_clock()
                event = parse_event(line, now)
                stamp = event[0] // 1000
                if stamp < max(cutoff, now - mono) or event in recent:
                    continue
                recent.append(event)
                status, container = capture(runner, sources, store, boot, event)
                if status:
                    note(status, stamp, container, event=event, monotonic_us=mono - (now - stamp))
    except KeyboardInterrupt:
        ended = 'stopped'
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    try:
        note(ended)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print('Could not save Docker event watcher history.', file=out)
        return 1
    if ended == 'interrupted':
        print('Docker event stream interrupted. Network events may be missing.', file=out)
    return 0 if ended == 'stopped' else 1


def watch(out, *, runner=None, sources=None):
    def stop(signum, frame):
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, stop)
    try:
        return run(out, runner=runner, sources=sources)
    finally:
        signal.signal(signal.SIGTERM, previous)
