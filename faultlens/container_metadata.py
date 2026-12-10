"""Validate the narrow runtime fields used to corroborate a local process."""
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import os
import re
import time

from .journal import bounded_structure, reject_constant, unique_object

ID = r'[0-9a-f]{64}'
REFERENCE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
COMPOSE_LABELS = ('com.docker.compose.project', 'com.docker.compose.service',
                  'com.docker.compose.project.config_files', 'com.docker.compose.project.working_dir',
                  'com.docker.compose.oneoff')


@dataclass(frozen=True)
class Metadata:
    identifier: str
    name: str
    pid: int
    started: datetime | None
    labels: tuple[tuple[str, str], ...] = ()
    created: datetime | None = None


def runtime_time(value):
    if isinstance(value, str) and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)', value):
        return datetime.fromisoformat(value)
    return None


def inspection(result):
    if len(result.stdout.encode()) > 262144:
        raise ValueError('Metadata limit')
    data = json.loads(result.stdout, object_pairs_hook=unique_object, parse_constant=reject_constant)
    bounded_structure(data)
    return data


def parse(result, reference):
    if result.state != 'completed' or result.returncode != 0:
        return None, 'Local runtime metadata was unavailable for the launcher reference.'
    try:
        data = inspection(result)
        identifier, name, state = data['Id'], data['Name'].removeprefix('/'), data['State']
        if not re.fullmatch(ID, identifier) or not REFERENCE.fullmatch(name):
            raise ValueError('Invalid container identity')
        if re.fullmatch(r'[0-9a-f]{12,64}', reference):
            matches = identifier.startswith(reference)
        else:
            matches = name == reference
        if not matches:
            return None, 'Runtime metadata did not match the name or ID from the launcher.'
        pid = state['Pid']
        if (state['Running'] is not True or state.get('Restarting') is True or state.get('Paused') is True
                or type(pid) is not int or not 1 < pid < 2**31):
            return None, 'Runtime metadata did not identify a stable running container PID.'
        config = data.get('Config') or {}
        return Metadata(identifier, name, pid, runtime_time(state.get('StartedAt')), compose_labels(config.get('Labels')),
                        runtime_time(data.get('Created'))), None
    except (KeyError, AttributeError, TypeError, ValueError, RecursionError):
        return None, 'Local runtime metadata was incomplete or malformed.'


def compose_dns_settings(result, identifier):
    """Extract only configured DNS overrides, including from stopped containers."""
    if result.state != 'completed' or result.returncode != 0:
        return {'state': 'Unknown', 'reason': 'Docker no longer exposes the replica’s metadata or local access is unavailable.'}
    try:
        data = inspection(result)
        if data['Id'] != identifier:
            return {'state': 'Unknown', 'reason': 'Docker returned a different container ID.'}
        labels = dict(compose_labels(data['Config']['Labels']))
        project, service, _, _, oneoff = COMPOSE_LABELS
        if (not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,127}', labels.get(project, ''))
                or not REFERENCE.fullmatch(labels.get(service, '')) or labels.get(oneoff, '').lower() != 'false'):
            return {'state': 'Unknown', 'reason': 'The retained metadata does not establish a regular Compose replica.'}
        created = runtime_time(data['Created'])
        if created is None:
            raise ValueError('Missing creation time')
        elapsed = created - datetime(1970, 1, 1, tzinfo=timezone.utc)
        created_us = (elapsed.days * 86400 + elapsed.seconds) * 1_000_000 + elapsed.microseconds
        dns = data['HostConfig']['Dns']
        if dns is None:
            dns = []
        if not isinstance(dns, list) or len(dns) > 16:
            raise ValueError('Invalid DNS list')
        nameservers = []
        for value in dns:
            if not isinstance(value, str) or len(value) > 45 or '%' in value:
                raise ValueError('Invalid DNS address')
            nameservers.append(str(ip_address(value)))
    except (KeyError, AttributeError, TypeError, ValueError, OverflowError, RecursionError):
        return {'state': 'Unknown', 'reason': 'Docker DNS overrides or the container creation time could not be validated.'}
    return {'state': 'Retained Docker settings', 'container_id': identifier, 'created_realtime_us': created_us,
            'project': labels[project], 'service': labels[service], 'nameservers': list(dict.fromkeys(nameservers))}


def compose_labels(labels):
    if not isinstance(labels, dict):
        return ()
    return tuple((key, value) for key in COMPOSE_LABELS if isinstance(value := labels.get(key), str) and len(value) <= 2048)


def private_init(sources, pid):
    text = sources.read(f'/proc/{pid}/status', limit=16384)
    rows = [line.split()[1:] for line in text.splitlines() if line.startswith('NSpid:')]
    if (len(rows) != 1 or len(rows[0]) < 2 or rows[0][0] != str(pid) or rows[0][-1] != '1'
            or any(not re.fullmatch(r'[1-9][0-9]{0,9}', value) for value in rows[0])):
        return False
    return os.stat(f'/proc/{pid}/ns/pid').st_ino != os.stat('/proc/self/ns/pid').st_ino


def launcher_owner(sources, pid):
    text = sources.read(f'/proc/{pid}/status', limit=16384)
    rows = [line.split()[1:] for line in text.splitlines() if line.startswith('Uid:')]
    if len(rows) != 1 or len(rows[0]) != 4 or not all(re.fullmatch(r'[0-9]{1,10}', value) for value in rows[0]):
        raise ValueError('Unresolved launcher UID')
    return int(rows[0][1])


def start_matches(sources, start_ticks, started):
    if started is None or not start_ticks:
        return False
    try:
        offsets = {tuple(row.split()) for row in sources.read('/proc/self/timens_offsets', limit=256).splitlines()}
        hz = os.sysconf('SC_CLK_TCK')
        if offsets != {('monotonic', '0', '0'), ('boottime', '0', '0')} or hz <= 0:
            return False
        before = time.time_ns()
        uptime = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        after = time.time_ns()
        elapsed = uptime - start_ticks * 1_000_000_000 // hz
        delta = int(started.timestamp() * 1_000_000_000) - (before - elapsed)
        return elapsed >= 0 and 0 <= after - before <= 100_000_000 and -1_000_000_000 <= delta <= 5_000_000_000
    except (OSError, ValueError, OverflowError):
        return False
