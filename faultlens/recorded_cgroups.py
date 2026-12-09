"""Decode Atop CGR resource measurements and optional PID membership."""

import re

from .journal import UNIT_NAME

MAX_CGROUP_ROWS = 1024
MAX_PIDS_PER_CGROUP = 4096
INTEGER = re.compile(r'-?[0-9]{1,20}\Z')
PID = re.compile(r'[1-9][0-9]{0,9}\Z')


def cgroup_path(value):
    return (isinstance(value, str) and len(value) <= 1024 and value.startswith('/')
            and (value == '/' or all(part and part not in ('.', '..') for part in value[1:].split('/')))
            and all(char.isprintable() and not char.isspace() for char in value))


def system_unit(path):
    if not cgroup_path(path):
        return None
    parts = path.split('/')[1:]
    if not parts or parts[0] != 'system.slice':
        return None
    for index, part in enumerate(parts[1:], 1):
        if part.endswith('.slice'):
            continue
        if (part.endswith('.service') and len(part) <= 255 and UNIT_NAME.fullmatch(part)
                and not part.startswith('@') and part.count('@') <= 1
                and not any(value.endswith(('.slice', '.scope', '.service')) for value in parts[index + 1:])):
            return part
        break
    return None


def measurements(values, page_size):
    # Atop 2.11/2.12 CGR C layout. Negative native counters denote missing
    # readings or an invalid delta. Memory.current is a snapshot in pages.
    def valid(index, multiplier=1):
        value = values[index]
        return value * multiplier if value >= 0 else None

    return {'cpu_user_us': valid(2), 'cpu_system_us': valid(3), 'charged_memory_bytes': valid(6, page_size),
            'read_bytes': valid(13), 'write_bytes': valid(14), 'cpu_some_us': valid(18),
            'memory_full_us': valid(21), 'io_full_us': valid(23)}


def membership(rows, page_size):
    if not rows or len(rows) > MAX_CGROUP_ROWS:
        return {'state': 'ambiguous' if rows else 'unavailable', 'members': {}, 'measurements': {}}
    counts, groups, direct = {}, {}, {}
    all_pids, seen_paths = set(), set()
    ambiguous = False
    for fields in rows:
        if len(fields) < 3 or not cgroup_path(fields[1]):
            ambiguous = True
            continue
        kind, path, *values = fields
        if kind == 'C':
            if path in seen_paths:
                direct.pop(path, None)
                ambiguous = True
                continue
            seen_paths.add(path)
            if len(values) != 24 or not all(INTEGER.fullmatch(v) for v in values):
                ambiguous = True
                continue
            values = list(map(int, values))
            if system_unit(path):
                direct[path] = measurements(values, page_size)
            count = values[0]
            if not 0 <= count <= MAX_PIDS_PER_CGROUP:
                ambiguous = True
                continue
            counts[path] = count
        elif kind == 'P' and path not in groups and len(values) <= MAX_PIDS_PER_CGROUP and all(PID.fullmatch(v) for v in values):
            pids = set(map(int, values))
            if len(pids) != len(values) or max(pids) >= 2**31 or all_pids.intersection(pids):
                ambiguous = True
                continue
            groups[path] = sorted(pids)
            all_pids.update(pids)
        else:
            ambiguous = True
    consistent = (not ambiguous and all(path in counts for path in groups)
                  and all(len(groups.get(path, ())) == count for path, count in counts.items()))
    return {'state': 'available' if consistent else 'ambiguous', 'members': groups if consistent else {},
            'measurements': direct}
