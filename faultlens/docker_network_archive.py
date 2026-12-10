"""Preserve small Docker IP observations and replay them against retained events."""
from dataclasses import asdict, dataclass, replace
import fcntl
import json
import os
from pathlib import Path
import pwd

from . import docker_network_history as network
from .journal import BOOT_ID, CLOCK_MAPPING_TOLERANCE_US, MAX_REALTIME_US, reject_constant, unique_object
from .local_storage import private_directory, read_private, replace_private

ARCHIVE = 'docker-network.json'
MAX_BYTES = 16 * 1024 * 1024
MAX_SAMPLES = 720
RETENTION_US = 7 * 24 * 3600 * 1_000_000
FIELDS = {'boot', 'observed_us', 'monotonic_us', 'owners', 'shared', 'events', 'since_us'}
PREFIX = b'{"version":1,"samples":['
SUFFIX = b']}\n'


def decode_sample(value):
    if not isinstance(value, dict) or set(value) != FIELDS:
        raise ValueError('Invalid Docker network observation')
    boot, stamp, mono, since = (value[key] for key in ('boot', 'observed_us', 'monotonic_us', 'since_us'))
    if (not isinstance(boot, str) or not BOOT_ID.fullmatch(boot) or boot == '0'*32
            or not all(type(number) is int for number in (stamp, mono, since))
            or not 0 <= since <= stamp <= MAX_REALTIME_US or not 0 <= mono <= stamp):
        raise ValueError('Invalid Docker network observation time')
    owners, shared, rows = (value[key] for key in ('owners', 'shared', 'events'))
    if (not isinstance(owners, dict) or not isinstance(shared, list) or not isinstance(rows, list)
            or len(rows) > network.DOCKER_LIMIT or len(shared) > network.DOCKER_LIMIT
            or not all(network.identifier(container) for container in shared)):
        raise ValueError('Invalid archived Docker network inventory')
    for address, candidates in owners.items():
        if (network.address(address) != address or not isinstance(candidates, list) or not candidates
                or any(not isinstance(owner, list) or len(owner) != 3 or not all(map(network.identifier, owner))
                       for owner in candidates)):
            raise ValueError('Invalid archived Docker IP assignment')
    normalized = {address: [tuple(owner) for owner in candidates] for address, candidates in owners.items()}
    return network.NetworkHistory(boot, stamp, mono, normalized, set(shared), network.event_rows(rows, since, stamp), since)


def read_samples(directory):
    value = json.loads(read_private(directory, ARCHIVE, MAX_BYTES), object_pairs_hook=unique_object,
                       parse_constant=reject_constant)
    if (not isinstance(value, dict) or value.get('version') != 1 or not isinstance(value.get('samples'), list)
            or len(value['samples']) > MAX_SAMPLES):
        raise ValueError('Unsupported Docker network archive')
    return [decode_sample(sample) for sample in value['samples']]


class DockerArchive:
    def __init__(self, base=None):
        # The CLI and the TUI collector use the same effective account even when HOME is unset.
        self.base = Path(base) if base is not None else Path(pwd.getpwuid(os.geteuid()).pw_dir) / '.local' / 'state'

    def load(self):
        directory = private_directory(self.base, 'faultlens')
        try:
            return read_samples(directory)
        finally:
            os.close(directory)

    def append(self, sample):
        directory = private_directory(self.base, 'faultlens', create=True)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                retained = read_samples(directory)
            except FileNotFoundError:
                retained = []
            key = sample.boot, sample.observed_us, sample.monotonic_us
            history = {(row.boot, row.observed_us, row.monotonic_us): row for row in retained}
            history[key] = sample
            newest = sorted(history.values(), key=lambda row: (row.observed_us, row.monotonic_us), reverse=True)
            threshold = newest[0].observed_us - RETENTION_US
            chunks = []
            added = False
            length = len(PREFIX) + len(SUFFIX)
            for row in newest[:MAX_SAMPLES]:
                if row.observed_us < threshold:
                    break
                payload = json.dumps({**asdict(row), 'shared': sorted(row.shared)}, separators=(',', ':')).encode()
                length += len(payload) + bool(chunks)
                if length > MAX_BYTES:
                    break
                chunks.append(payload)
                added |= row is sample
            if not added:
                raise ValueError('Docker observation falls outside the archive retention limits')
            replace_private(directory, ARCHIVE, PREFIX + b','.join(reversed(chunks)) + SUFFIX)
            return len(chunks)
        finally:
            os.close(directory)


def load():
    try:
        samples = DockerArchive().load()
    except FileNotFoundError:
        return [], network.gap('No Docker IP archive recorded for this account. Use record-docker-network to capture one.')
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return [], network.gap('The local Docker IP archive is unavailable or invalid.')
    return samples, {'state': 'Available', 'samples': len(samples)}


def record(runner=None, sources=None):
    from .commands import CommandRunner

    sample, coverage = network.collect(runner if runner is not None else CommandRunner(), sources)
    if sample is None:
        return coverage
    try:
        retained = DockerArchive().append(sample)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return network.gap('Could not save the local Docker IP archive. Existing history was not replaced.')
    return {'state': 'Recorded', 'boot_id': sample.boot, 'observed_realtime_us': sample.observed_us,
            'addresses': len(sample.owners), 'samples_retained': retained}


def aligned(sample, ref):
    wall_delta = sample.observed_us - ref['realtime_us']
    mono_delta = sample.monotonic_us - ref['monotonic_us']
    return (sample.boot == ref['boot_id'] and abs(wall_delta - mono_delta) <= CLOCK_MAPPING_TOLERANCE_US
            and (wall_delta <= 0 or mono_delta >= 0) and (wall_delta >= 0 or mono_delta <= 0))


@dataclass
class EventSpan:
    """Snapshots connected by exact event overlap in one boot and clock scope."""
    samples: list
    events: list

    @property
    def start(self):
        return self.events[0][0] // 1000

    @property
    def end(self):
        return self.samples[-1].observed_us

    def at(self, sample):
        # This is an analysis view, never written as a single engine snapshot.
        observed = set(sample.events)
        return replace(sample, events=[row for row in self.events if row[0] <= sample.observed_us * 1000 or row in observed])


def event_spans(samples, ref):
    eligible = sorted((sample for sample in samples if sample.events and aligned(sample, ref)),
                      key=lambda sample: (sample.observed_us, sample.monotonic_us))
    parents = list(range(len(eligible)))

    def root(index):
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    witnesses = {}
    for index, sample in enumerate(eligible):
        for event in sample.events:
            other = witnesses.setdefault(event, index)
            parents[root(index)] = root(other)
    groups = {}
    for index, sample in enumerate(eligible):
        groups.setdefault(root(index), []).append(sample)
    spans = [EventSpan(group, sorted({row for sample in group for row in sample.events}))
             for group in groups.values()]
    return sorted(spans, key=lambda span: (span.start, span.end))


def evidence_view(spans, sample):
    if sample is not None:
        for span in spans:
            if any(member is sample for member in span.samples):
                return span.at(sample)
    return sample


def bridge(before, after, source, ref):
    assignment = before.assignment(source, before.reference)
    if assignment['state'] != 'Supported assignment':
        return assignment
    container, nid, endpoint = (assignment[key] for key in ('container_id', 'network_id', 'endpoint_id'))
    anchor = assignment['connect_time_nano'], 'network', 'connect', nid, container
    if anchor not in after.events:
        return network.gap('The later Docker event buffer does not reach the recorded attachment.')
    changes = [row for row in after.changes_since(anchor)
               if row[2] != 'start' or row[0] // 1000 > before.observed_us]
    if any(row[0] // 1000 <= ref['realtime_us'] for row in changes):
        return network.gap('Docker recorded a release or change before this DNS attempt.', blocks=True)
    release = next((row for row in changes if row[2] in {'disconnect', 'die', 'stop', 'destroy', 'remove'}), None)
    unchanged = (after.owners.get(source) == [(container, nid, endpoint)] and container not in after.shared)
    if not unchanged and not release:
        return network.gap('The archived IP changed and its release time is missing.', blocks=True)
    if after.shared.intersection({container}) or len(after.owners.get(source, ())) > 1:
        return network.gap('The later inventory records a shared source IP or namespace.', blocks=True)
    if release:
        release_us = release[0] // 1000
        return {**assignment, 'archive': True, 'verified_through_realtime_us': release_us - 1,
                'release_realtime_us': release_us}
    return {**assignment, 'archive': True, 'verified_through_realtime_us': after.observed_us}


def bounded_assignment(before, after, source, ref):
    backward = after.assignment(source, ref) if after else None
    if before:
        owners = before.owners.get(source, ())
        if len(owners) > 1 or (owners and owners[0][0] in before.shared):
            return {**network.gap('The archived source IP or network namespace was shared.', blocks=True),
                    'contested': True, 'endpoint_candidates': network.endpoint_candidates(owners)}
        if after:
            forward = bridge(before, after, source, ref)
            if backward and backward['state'] == 'Supported assignment':
                if forward['state'] == 'Supported assignment' and any(
                        backward[key] != forward[key] for key in ('container_id', 'network_id', 'endpoint_id')):
                    return {**network.gap('Archived observations support conflicting IP assignments.', blocks=True),
                            'contested': True}
                return {**backward, 'archive': True}
            return forward
        return network.gap('No later observation bounds the archived IP assignment at the DNS attempt.')
    if backward and backward['state'] == 'Supported assignment':
        return {**backward, 'archive': True}
    return backward if after else network.gap('No archived IP observation covers this attempt.')


def assignment(samples, live, source, ref):
    """Replay only aligned observations in one boot and never extend an open lease."""
    retained = sorted((sample for sample in samples if aligned(sample, ref)), key=lambda sample: sample.monotonic_us)
    if not retained:
        return network.gap('No archived IP observation aligns with this attempt.')
    before = max((sample for sample in retained if sample.observed_us < ref['realtime_us']),
                 key=lambda sample: sample.monotonic_us, default=None)
    after = next((sample for sample in retained if sample.observed_us >= ref['realtime_us']), None)
    if before and after is None and live and aligned(live, ref) and live.observed_us >= ref['realtime_us']:
        after = live
    result = bounded_assignment(before, after, source, ref)
    if (result['state'] == 'Supported assignment' or result.get('contested') or not after or
            not any(sample and source in sample.owners for sample in (before, after))):
        return result
    # A saved slice can extend the buffer only through exact event overlap.
    spans = event_spans(retained + ([live] if live else []), ref)
    expanded = bounded_assignment(evidence_view(spans, before), evidence_view(spans, after), source, ref)
    return {**expanded, 'durable_events': True} if expanded['state'] == 'Supported assignment' else expanded


def journal_assignment(samples, live, source, ref, witnesses, references):
    """Corroborate ordinary inventory observations with journal lifecycle sequences."""
    if not witnesses:
        return None
    observations = sorted((sample for sample in [*samples, *([live] if live else [])] if aligned(sample, ref)),
                          key=lambda sample: sample.monotonic_us)
    before = max((sample for sample in observations if sample.observed_us < ref['realtime_us']),
                 key=lambda sample: sample.monotonic_us, default=None)
    after = next((sample for sample in observations if sample.observed_us >= ref['realtime_us']), None)
    if not any(sample and source in sample.owners for sample in (before, after)):
        return None
    spans = event_spans([*observations, *witnesses], ref)
    for span in spans:
        journal = [sample for sample in witnesses if any(member is sample for member in span.samples)]
        if not journal or not any(member is before or member is after for member in span.samples):
            continue
        # Journal records can close a recorded lease when no later inventory is available.
        tail = min((sample for sample in journal if sample.observed_us >= ref['realtime_us']),
                   key=lambda sample: sample.observed_us, default=None)
        expanded_before = span.at(before) if any(member is before for member in span.samples) else before
        for following in (after, tail):
            if following is None or not any(member is following for member in span.samples):
                continue
            expanded_after = span.at(following)
            native = set(following.events) if following is after else set()
            if before:
                native.update(before.events)
            used = [event for event in expanded_after.events if event not in native and
                    (ref['boot_id'], event) in references]
            if not used:
                continue
            if following is tail:
                owners = before.owners.get(source, ()) if before else ()
                if len(owners) != 1:
                    continue
                container, network_id, _ = owners[0]
                # A journal witness has no inventory. Require an actual release before using it as an endpoint.
                if not any((kind == 'container' and resource == container and action in {'die', 'stop', 'destroy'})
                           or (kind == 'network' and resource == network_id and
                               (action in {'destroy', 'remove'} or (action == 'disconnect' and member == container)))
                           for _, kind, action, resource, member in used):
                    continue
            result = bounded_assignment(expanded_before, expanded_after, source, ref)
            if result.get('blocks_address_match'):
                owners = [owner for sample in (before, after) if sample for owner in sample.owners.get(source, ())]
                relevant = any(stamp//1000 <= ref['realtime_us'] and (
                    (kind == 'container' and resource == container and action != 'start') or
                    (kind == 'network' and resource == network_id and member in ('', container)))
                    for stamp, kind, action, resource, member in used for container, network_id, _ in owners)
                if not relevant:
                    continue
            if result['state'] == 'Supported assignment' or result.get('blocks_address_match'):
                selected = used if len(used) <= 8 else used[:4] + used[-4:]
                return {**result, 'journal_events': [references[ref['boot_id'], event] for event in selected]}
    return None


RELEASE = {'disconnect', 'die', 'stop', 'destroy', 'remove'}


def journal_lease(observation, span, source, ref, references):
    sample = observation.sample
    anchor, = sample.events
    at = ref['realtime_us']
    joined = anchor[0] // 1000
    if at < joined:
        return None
    if at == joined:
        return {**network.gap('The DNS attempt and a Docker connection share the same timestamp.', blocks=True),
                'contested': True}

    proof = sample.assignment(source, sample.reference)
    if proof['state'] != 'Supported assignment':
        return proof
    changes = replace(sample, events=span.events).changes_since(anchor)
    boundary = next((row for row in changes if row[2] != 'start' or row[0] // 1000 > sample.observed_us), None)
    ended = boundary[0] // 1000 if boundary else None
    released = bool(boundary and boundary[2] in RELEASE)
    if ended is not None and ended <= sample.observed_us:
        return {**network.gap('Journal lifecycle events conflict with the recorded IP observation.', blocks=True),
                'contested': True}
    if ended == at:
        return {**network.gap('The DNS attempt and a Docker release or change share the same timestamp.', blocks=True),
                'contested': True}
    if ended is not None and at > ended and (released or boundary[2] == 'connect'):
        return None
    if at > sample.observed_us and not (released and at < ended):
        return network.gap('No confirmed release or later IP observation bounds this journal assignment.', blocks=True)

    result = {**proof, 'archive': True, 'journal_ip': observation.reference,
              'verified_through_realtime_us': ended - 1 if released else sample.observed_us}
    if released:
        result['release_realtime_us'] = ended
        if release_ref := references.get((ref['boot_id'], boundary)):
            result['journal_events'] = [release_ref]
    return result


def journal_ip_assignment(samples, live, source, ref, witnesses, references, inventory):
    """Resolve the recorded attachment that covers the attempt, rather than the nearest IP record."""
    notes = [row for row in inventory if source in row.sample.owners and aligned(row.sample, ref)
             and abs(row.sample.observed_us - ref['realtime_us']) <= network.LOOKBACK_US]
    if not notes:
        return None
    spans = event_spans([*samples, *([live] if live else []), *(row.sample for row in notes), *witnesses], ref)
    by_sample = {id(sample): span for span in spans for sample in span.samples}
    proven, uncertain = {}, {}
    for row in notes:
        sample = row.sample
        key = sample.events[0], sample.owners[source][0]
        result = journal_lease(row, by_sample[id(sample)], source, ref, references)
        if result and result['state'] == 'Supported assignment':
            if any(aligned(other, ref) and other.observed_us == sample.observed_us and source in other.owners
                   and other.owners[source] != sample.owners[source] for other in [*samples, *([live] if live else [])]):
                return {**network.gap('Journal and inventory observations disagree about the source address.',
                                      blocks=True), 'contested': True}
            if key not in proven or sample.observed_us > proven[key]['inventory_realtime_us']:
                proven[key] = result
        elif result:
            if result.get('contested'):
                return result
            uncertain[key] = result

    if len(proven) > 1 or (proven and uncertain.keys() - proven.keys()) or len(uncertain) > 1:
        return {**network.gap('Journal IP assignments overlap or leave competing attachments unresolved.', blocks=True),
                'contested': True,
                'endpoint_candidates': network.endpoint_candidates(owner for _, owner in proven.keys() | uncertain.keys())}
    if proven:
        return next(iter(proven.values()))
    if uncertain:
        return next(iter(uncertain.values()))
    return network.gap('No journaled Docker attachment covers the time of the DNS attempt.', blocks=True)
