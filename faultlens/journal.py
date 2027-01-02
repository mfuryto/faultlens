"""Strict, bounded journal normalization; raw messages are retained in memory only."""
from dataclasses import dataclass
import json
import hashlib
import math
import re

BOOT_ID = re.compile(r'[0-9a-f]{32}\Z')
CURSOR = re.compile(r'[A-Za-z0-9_=;:-]{1,1024}\Z')
CLOCK_MAPPING_TOLERANCE_US = 2000000
MAX_RECORDS = 500
MAX_BYTES = 262144
MAX_REALTIME_US = 253402300799999999
UNIT_START_FAILED = 'be02cf6855d2428ba40df7e9d022f03d'
UNIT_STARTING = '7d4958e842da4a758f6c1cdc7b361dc5'
UNIT_STARTED = '39f53479d3a045ac8e11786248231fbf'
UNIT_STOPPED = '9d1aaa27d60140bd96365438aad20286'
UNIT_RESTART_SCHEDULED = '5eb03494b6584870a536b337290809b3'
UNIT_FAILURE_RESULT = 'd9b373ed55a64feb8242e02dbe79a49c'
SERVICE_LIFECYCLE = {
    UNIT_START_FAILED: 'failed', UNIT_FAILURE_RESULT: 'failed',
    UNIT_RESTART_SCHEDULED: 'restart', UNIT_STARTING: 'starting',
    UNIT_STARTED: 'started', UNIT_STOPPED: 'stopped',
}
UNIT_RELOADING = 'd34d037fff1847e6ae669a370e694725'
UNIT_RELOADED = '7b05ebc668384222baa8881179cfda54'
INVALID_CONFIGURATION = 'c772d24e9a884cbeb9ea12625c306c01'
MANAGER_RELOAD_MESSAGES = ('Reloading.', 'Reloading...')
SYSTEMD_EVENT_IDS = (*SERVICE_LIFECYCLE, UNIT_RELOADING, UNIT_RELOADED, INVALID_CONFIGURATION)
UNIT_OOM_KILL = 'fe6faa94e7774663a0da52717891d8ef'
SHUTDOWN_REQUEST = '98268866d1d54a499c4e98921d93bc40'
JOURNAL_DROPPED = 'a596d6fe7bfa4994828e72309e95d61e'
JOURNAL_MISSED = 'e9bf28e6e834481bb6f48f548ad13606'

APPLICATION_FIELDS = ('HTTP_ROLE', 'HTTP_REQUEST_METHOD', 'HTTP_RESPONSE_STATUS_CODE', 'HTTP_ROUTE')
SYSTEMD_UNIT_FIELDS = ('_SYSTEMD_UNIT', 'UNIT', 'OBJECT_SYSTEMD_UNIT', 'COREDUMP_UNIT')
SYSTEMD_INVOCATION_FIELDS = ('_SYSTEMD_INVOCATION_ID', 'INVOCATION_ID', 'OBJECT_SYSTEMD_INVOCATION_ID')
SYSTEMD_FIELDS = (*SYSTEMD_UNIT_FIELDS, *SYSTEMD_INVOCATION_FIELDS, 'JOB_RESULT', 'JOB_ID', 'JOB_TYPE',
                  'CONFIG_FILE', 'CONFIG_LINE')
UNIT_NAME = re.compile(
    r'(?:[A-Za-z0-9:_.@-]|\\x[0-9a-fA-F]{2})+\.'
    r'(?:service|socket|device|mount|automount|swap|target|path|timer|slice|scope)'
)
INVOCATION_ID = re.compile(r'[0-9a-f]{32}')
BLOCK_DEVICE = re.compile(r'b(?:0|[1-9][0-9]{0,3}):(?:0|[1-9][0-9]{0,6})')
JOB_RESULT = re.compile(r'[a-z][a-z0-9-]{0,63}')


CONTAINER_FIELDS = ('_EXE', 'PODMAN_EVENT', 'PODMAN_TYPE', 'PODMAN_ID', 'PODMAN_NAME',
                    'CONTAINER_ID_FULL', 'CONTAINER_ID', 'CONTAINER_NAME', 'CONTAINER_PARTIAL_MESSAGE')
CONTAINER_ACTIONS = ('start', 'stop', 'restart', 'die', 'died')
CONTAINER_ID = re.compile(r'[0-9a-f]{64}')
CONTAINER_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
PODMAN_EXECUTABLES = ('/usr/bin/podman', '/bin/podman', '/usr/local/bin/podman')
DOCKERD_EXECUTABLES = ('/usr/bin/dockerd', '/bin/dockerd', '/usr/sbin/dockerd', '/usr/local/bin/dockerd')
CRON_EXECUTABLES = ('/usr/sbin/cron', '/usr/sbin/crond', '/sbin/cron', '/sbin/crond')
NETWORKD_EXECUTABLES = ('/usr/lib/systemd/systemd-networkd', '/lib/systemd/systemd-networkd')
RCLONE_EXECUTABLES = ('/usr/bin/rclone', '/usr/local/bin/rclone', '/bin/rclone')
SMARTD_EXECUTABLES = ('/usr/sbin/smartd', '/sbin/smartd', '/usr/local/sbin/smartd')
NFT_EXECUTABLES = ('/usr/sbin/nft', '/usr/bin/nft', '/sbin/nft', '/usr/local/sbin/nft')


def container_metadata(item):
    fields = {}
    for key in CONTAINER_FIELDS:
        value = item.get(key)
        if not isinstance(value, str) or len(value) > 128:
            continue
        if key == 'CONTAINER_NAME':
            value = value.removeprefix('/')
        if ((key == '_EXE' and value in (*PODMAN_EXECUTABLES, *NFT_EXECUTABLES, *DOCKERD_EXECUTABLES))
                or (key == 'PODMAN_EVENT' and value in CONTAINER_ACTIONS)
                or (key == 'PODMAN_TYPE' and value == 'container')
                or (key in {'PODMAN_ID', 'CONTAINER_ID_FULL'} and CONTAINER_ID.fullmatch(value))
                or (key == 'CONTAINER_ID' and re.fullmatch(r'[0-9a-f]{12}', value))
                or (key == 'CONTAINER_PARTIAL_MESSAGE' and value == 'true')
                or (key in {'PODMAN_NAME', 'CONTAINER_NAME'} and CONTAINER_NAME.fullmatch(value))):
            fields[key] = value
    return tuple(fields.items())


def systemd_metadata(item):
    """Keep valid optional fields individually, preserving the original field names."""
    values, rejected = [], []
    for key in SYSTEMD_FIELDS:
        if key not in item:
            continue
        value = item[key]
        if not isinstance(value, str) or len(value) > 255:
            valid = False
        elif key in SYSTEMD_UNIT_FIELDS:
            valid = UNIT_NAME.fullmatch(value) and not value.startswith('@') and value.count('@') <= 1
        elif key in SYSTEMD_INVOCATION_FIELDS:
            valid = INVOCATION_ID.fullmatch(value) and value != '0' * 32
        elif key in {'JOB_ID', 'CONFIG_LINE'}:
            valid = re.fullmatch(r'[1-9][0-9]{0,9}', value) and int(value) <= 4294967295
        elif key == 'CONFIG_FILE':
            valid = all(char.isprintable() for char in value) and bool(value.strip())
        else:
            valid = JOB_RESULT.fullmatch(value)
        if valid:
            values.append((key, value))
        else:
            rejected.append(key)
    return tuple(values), tuple(rejected)


def validate_window(since_us=None, until_us=None):
    for value in (since_us, until_us):
        if value is not None and (type(value) is not int or not 0 <= value <= MAX_REALTIME_US):
            raise ValueError('Invalid journal time boundary')
    if since_us is not None and until_us is not None and since_us > until_us:
        raise ValueError('Journal start exceeds end')


@dataclass(frozen=True)
class Boot:
    index: int
    boot_id: str


@dataclass(frozen=True)
class Entry:
    boot_id: str
    realtime_us: int
    monotonic_us: int
    cursor: str | None
    transport: str
    pid: str
    comm: str
    message_id: str
    message: str | None
    priority: str = ''
    uid: str = ''
    raw_message: object = None
    unit_metadata: tuple[tuple[str, str], ...] = ()
    rejected_unit_metadata: tuple[str, ...] = ()
    kernel_device: str | None = None
    reported_errno: int | None = None
    container_fields: tuple[tuple[str, str], ...] = ()
    runtime_executable: str | None = None
    hostname: str | None = None
    systemd_cgroup: str | None = None
    http_response: dict | None = None
    udev_sysname: str | None = None
    udev_devlinks: tuple[str, ...] = ()

    def reference(self) -> dict:
        return {'source': 'systemd-journal', 'boot_id': self.boot_id,
                'realtime_us': self.realtime_us, 'monotonic_us': self.monotonic_us,
                'cursor_sha256': hashlib.sha256(self.cursor.encode()).hexdigest() if self.cursor else None}


def evidence_record(entry):
    """Local administrator view; preserve original MESSAGE and an actionable cursor."""
    record = {'reference': dict(entry.reference(), cursor=entry.cursor),
            'metadata': {'transport': entry.transport, 'uid': entry.uid, 'pid': entry.pid,
                         'comm': entry.comm, 'message_id': entry.message_id, 'priority': entry.priority},
            'message': entry.raw_message, 'analysis_text_available': entry.message is not None}

    if entry.reported_errno is not None:
        record['metadata']['reported_errno'] = entry.reported_errno
    if entry.kernel_device is not None:
        record['metadata']['kernel_device'] = entry.kernel_device
    if entry.udev_devlinks:
        record['metadata']['udev_sysname'] = entry.udev_sysname
        record['metadata']['udev_devlinks'] = list(entry.udev_devlinks)
    if entry.unit_metadata:
        record['unit_metadata'] = dict(entry.unit_metadata)
    if entry.rejected_unit_metadata:
        record['rejected_unit_metadata'] = list(entry.rejected_unit_metadata)
    if entry.runtime_executable is not None:
        record['metadata']['runtime_executable'] = entry.runtime_executable
    if entry.container_fields:
        record['container_fields'] = dict(entry.container_fields)
    if entry.hostname:
        record['reported_hostname'] = entry.hostname
    if entry.systemd_cgroup:
        record['systemd_cgroup'] = entry.systemd_cgroup
    if entry.http_response:
        record['http_response'] = dict(entry.http_response)
    return record


def boots(text: str) -> list[Boot]:
    if len(text.encode('utf-8')) > MAX_BYTES:
        raise ValueError('Boot listing exceeds limit')
    result, indices, identities = [], set(), set()
    header_seen = False
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if fields == ['IDX', 'BOOT', 'ID', 'FIRST', 'ENTRY', 'LAST', 'ENTRY']:
            if header_seen or result:
                raise ValueError('Unexpected boot listing header')
            header_seen = True
            continue
        if len(fields) < 3 or not re.fullmatch(r'-?[0-9]{1,6}', fields[0]) or not BOOT_ID.fullmatch(fields[1]):
            raise ValueError('Malformed boot listing')
        index = int(fields[0])
        if index > 0 or index in indices or fields[1] in identities or len(result) >= 128:
            raise ValueError('Ambiguous or excessive boot listing')
        indices.add(index)
        identities.add(fields[1])
        result.append(Boot(index, fields[1]))
    return sorted(result, key=lambda item: item.index, reverse=True)


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('Duplicate journal field')
        value[key] = item
    return value


def reject_constant(_value):
    raise ValueError('Non-finite journal JSON constant')


def bounded_structure(value):
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > 32:
            raise ValueError('Journal JSON structure exceeds depth limit')
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError('Non-finite journal JSON number')
        if isinstance(item, dict):
            pending.extend((child, depth+1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth+1) for child in item)


def timestamp(value, maximum):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,20}', value):
        raise ValueError('Invalid journal timestamp')
    value = int(value)
    if value > maximum:
        raise ValueError('Journal timestamp out of range')
    return value


def entries(text: str, boot_id: str, *, validator=None) -> tuple[list[Entry], bool, int]:
    if validator is not None and not callable(validator):
        raise ValueError('Invalid entry validator')
    if not BOOT_ID.fullmatch(boot_id) or len(text.encode('utf-8')) > MAX_BYTES:
        raise ValueError('Invalid journal scope or size')
    from .application_health import structured_response
    from .recorded_cgroups import cgroup_path

    result, seen = [], set()
    unsupported = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        if len(result) >= MAX_RECORDS + 1:
            raise ValueError('Too many journal records')
        try:
            item = json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant)
            bounded_structure(item)
        except (ValueError, RecursionError) as exc:
            raise ValueError('Invalid journal JSON') from exc
        if not isinstance(item, dict) or item.get('_BOOT_ID') != boot_id:
            raise ValueError('Journal record does not belong to selected boot')
        realtime = timestamp(item.get('__REALTIME_TIMESTAMP'), MAX_REALTIME_US)
        monotonic = timestamp(item.get('__MONOTONIC_TIMESTAMP'), 10**20 - 1)
        cursor = item.get('__CURSOR')
        if cursor is not None:
            if not isinstance(cursor, str) or not CURSOR.fullmatch(cursor) or cursor in seen:
                raise ValueError('Invalid or duplicate journal cursor')
            seen.add(cursor)
        for key in ('_TRANSPORT', '_PID', '_COMM', 'MESSAGE_ID', 'PRIORITY', '_UID'):
            if not isinstance(item.get(key, ''), str) or len(item.get(key, '')) > 128:
                raise ValueError('Invalid journal metadata')
        if item.get('PRIORITY', '') and not re.fullmatch(r'[0-7]', item['PRIORITY']):
            raise ValueError('Invalid journal priority')
        message = item.get('MESSAGE')
        if not isinstance(message, str) or len(message) > 8192:
            message = None
            unsupported += 1
        unit_metadata, rejected_unit_metadata = systemd_metadata(item)
        device = item.get('_KERNEL_DEVICE')
        if (item.get('_TRANSPORT') != 'kernel' or not isinstance(device,str)
                or not BLOCK_DEVICE.fullmatch(device)):
            device = None
        elif any(int(number)>limit for number,limit in zip(device[1:].split(':'),(4095,1048575))):
            device = None
        reported_errno = item.get('ERRNO')
        if isinstance(reported_errno,str) and re.fullmatch(r'[1-9][0-9]{0,3}',reported_errno) and int(reported_errno)<=4095:
            reported_errno = int(reported_errno)
        else:
            reported_errno = None
        executable = item.get('_EXE')
        if executable not in (*CRON_EXECUTABLES, *NETWORKD_EXECUTABLES, *SMARTD_EXECUTABLES, *RCLONE_EXECUTABLES):
            executable = None
        hostname = item.get('_HOSTNAME')
        if not isinstance(hostname, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,252}', hostname):
            hostname = None
        group = item.get('_SYSTEMD_CGROUP')
        sysname = item.get('_UDEV_SYSNAME')
        links = item.get('_UDEV_DEVLINK')
        links = [links] if isinstance(links, str) else links
        wwn_links = ()
        if (device and isinstance(sysname, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', sysname)
                and isinstance(links, list) and len(links) <= 64):
            wwn_links = tuple(link for link in links if isinstance(link, str) and
                              re.fullmatch(r'/dev/disk/by-id/wwn-0x[0-9a-fA-F]{16}(?:-part[1-9][0-9]{0,8})?', link))
        entry = Entry(boot_id, realtime, monotonic, cursor, item.get('_TRANSPORT', ''),
                      item.get('_PID', ''), item.get('_COMM', ''), item.get('MESSAGE_ID', ''), message,
                      item.get('PRIORITY', ''), item.get('_UID', ''), item.get('MESSAGE'),
                      unit_metadata, rejected_unit_metadata, device, reported_errno, container_metadata(item), executable,
                      hostname, group if cgroup_path(group) else None, structured_response(item),
                      sysname if wwn_links else None, wwn_links)
        if validator is not None and not validator(entry):
            raise ValueError('Unexpected journal candidate')
        result.append(entry)
    # A monotonic boot-local timeline survives wall-clock steps. Stable ties preserve input order.
    result.sort(key=lambda entry: entry.monotonic_us)
    limited = len(result) > MAX_RECORDS
    return result[-MAX_RECORDS:], limited, unsupported
