"""Bounded APT transactions, terminal evidence and unattended upgrade reports."""
from collections import defaultdict
from datetime import datetime
import gzip
import io
import re
import time
import zlib

def local_times(value):
    """Return all viable instants under the host's current local timezone rules."""
    try:
        date = datetime.strptime(value, '%Y-%m-%d %H:%M:%S')
        parts = date.timetuple()[:6]
        return {int(stamp) * 1_000_000 for dst in (-1, 0, 1)
                if time.localtime(stamp := time.mktime((*parts, 0, 0, dst)))[:6] == parts}
    except (ValueError, OSError, OverflowError):
        return set()


def rotations(path):
    return path, path + '.1', path + '.1.gz'


HISTORY = rotations('/var/log/apt/history.log')
TERMINAL = rotations('/var/log/apt/term.log')
UNATTENDED = rotations('/var/log/unattended-upgrades/unattended-upgrades.log')
PACKAGE = r'[a-z0-9][a-z0-9+.-]{0,127}(?::[a-z0-9-]{1,32})?'
VERSION = r'[A-Za-z0-9.+:~_-]{1,128}'
ITEM = re.compile(rf'({PACKAGE}) \(({VERSION})(?:, ({VERSION}))?\)')
ACTIONS = {'Install', 'Reinstall', 'Upgrade', 'Downgrade', 'Remove', 'Purge'}
CONFIGURE = re.compile(rf'Setting up ({PACKAGE}) \(({VERSION})\) \.\.\.')
SERVICE_FAILURE = re.compile(r'Job for ([A-Za-z0-9_.@:-]{1,160}\.service) failed(?:\.| because .*)')
LOG_MESSAGE = re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:,\d{3})? (INFO|WARNING|ERROR) (.{1,1024})')
BYTE_LIMIT = 262144


def timestamp(value):
    values = local_times(value)
    return next(iter(values)) if len(values) == 1 else None


def source(path, number, message):
    return {'path': path, 'line': number, 'message': message}


def blocks(content, start_key, end_key):
    block = []
    for number, line in enumerate(content.splitlines(), 1):
        if line.startswith(start_key + ': '):
            if block:
                yield block, False
            block = [(number, line)]
        elif block:
            block.append((number, line))
            if line.startswith(end_key + ': '):
                yield block, True
                block = []
    if block:
        yield block, False


def apt_items(action, value):
    for raw in re.split(r'(?<=\)), ', value):
        item = ITEM.fullmatch(raw)
        if item is None:
            raise ValueError('Unsupported APT package entry')
        package, first, second = item.groups()
        if action in {'Upgrade', 'Downgrade'} and second:
            yield package, first, second, raw
        elif action == 'Install' and second in {None, 'automatic'}:
            yield package, '<none>', first, raw
        elif action == 'Reinstall' and second is None:
            yield package, first, first, raw
        elif action in {'Remove', 'Purge'} and second is None:
            yield package, first, '<none>', raw
        else:
            raise ValueError('Unsupported APT version fields')


def transactions(content, path):
    for block, closed in blocks(content, 'Start-Date', 'End-Date'):
        start = timestamp(block[0][1].split(': ', 1)[1])
        end = timestamp(block[-1][1].split(': ', 1)[1]) if closed else None
        if start is None or closed and (end is None or end < start):
            yield None
            continue
        tags = {}
        for number, line in block:
            key, sep, value = line.partition(': ')
            if sep and key in ACTIONS | {'Commandline', 'Error'}:
                if key in tags:
                    break
                tags[key] = (number, value)
        else:
            try:
                changes = [(key.lower(), package, old, new,
                            source(path, number, f'{key}: {raw}'))
                           for key, (number, value) in tags.items() if key in ACTIONS
                           for package, old, new, raw in apt_items(key, value)]
            except ValueError:
                yield None
                continue
            command = tags.get('Commandline', (0, ''))[1].split()
            unattended = bool(command and command[0] in {
                'unattended-upgrade', 'unattended-upgrades', '/usr/bin/unattended-upgrade',
                '/usr/bin/unattended-upgrades'})
            refs = [source(path, *block[0])]
            if closed:
                refs.append(source(path, *block[-1]))
            if 'Error' in tags:
                number, _ = tags['Error']
                refs.append(source(path, number, 'Error: recorded by APT'))
            yield {'start': start, 'end': end, 'failed': 'Error' in tags, 'unattended': unattended,
                   'changes': changes, 'references': refs}
            continue
        yield None


def terminal_failures(content, path):
    for block, closed in blocks(content, 'Log started', 'Log ended'):
        if not closed:
            yield None
            continue
        start = timestamp(block[0][1].split(': ', 1)[1])
        end = timestamp(block[-1][1].split(': ', 1)[1])
        if start is None or end is None or end < start:
            yield None
            continue
        configuring = setting = None
        failures = []
        for number, line in block[1:-1]:
            if match := CONFIGURE.fullmatch(line):
                configuring = match.groups()
                setting = source(path, number, line)
            elif line.startswith(('Setting up ', 'Processing triggers for ', 'Removing ', 'Purging ',
                                  'Unpacking ', 'Preparing to unpack ', 'dpkg: ', 'Errors were encountered')):
                configuring = setting = None
            elif configuring and (match := SERVICE_FAILURE.fullmatch(line)):
                failures.append((*configuring, match[1], setting, source(path, number, line)))
        yield (start, end), failures


def unattended_runs(content, path):
    start = requested = None
    for number, line in enumerate(content.splitlines(), 1):
        match = LOG_MESSAGE.fullmatch(line)
        if not match:
            continue
        date, level, message = match.groups()
        if message == 'Starting unattended upgrades script':
            start = source(path, number, line)
            requested = None
        elif start and message.startswith('Packages that will be upgraded: '):
            candidates = message.split(': ', 1)[1].split()
            requested = source(path, number, line) if candidates and all(
                re.fullmatch(PACKAGE, name) for name in candidates) else None
        elif start and (message in {'All upgrades installed', 'Installing the upgrades failed!'} or level == 'ERROR'):
            stamp = timestamp(date)
            if stamp is None:
                yield None
            elif requested or message == 'Installing the upgrades failed!':
                yield stamp, message == 'All upgrades installed' and level == 'INFO', [
                    item for item in (start, requested, source(path, number, line) if message in {
                        'All upgrades installed', 'Installing the upgrades failed!'} else
                        source(path, number, 'ERROR reported by unattended-upgrade')) if item]
            start = requested = None


def read_sources(reader, paths, parser, coverage):
    for path in paths:
        try:
            if path.endswith('.gz'):
                with gzip.GzipFile(fileobj=io.BytesIO(reader.read_bytes(path, BYTE_LIMIT))) as compressed:
                    decoded = compressed.read(BYTE_LIMIT + 1)
                if len(decoded) > BYTE_LIMIT:
                    raise ValueError('Expanded log exceeds limit')
                content = decoded.decode('utf-8')
            else:
                content = reader.read(path, BYTE_LIMIT)
        except (OSError, ValueError, KeyError, AttributeError, EOFError, zlib.error):
            coverage[path] = 'Missing, unreadable or over byte limit'
            continue
        skipped = 0
        for item in parser(content, path):
            if item is None:
                skipped += 1
            else:
                yield item
        coverage[path] = f'Partial · {skipped} incomplete or invalid records omitted' if skipped else 'Read'


def collect(reader, since, until):
    coverage = {}
    if since is None or until is None:
        return [], [], {}, dict.fromkeys(HISTORY + TERMINAL + UNATTENDED, 'No bounded wall-clock window')
    apt = [row for row in read_sources(reader, HISTORY, transactions, coverage)
           if row['start'] <= until and (row['end'] is None and row['start'] >= since
                                        or row['end'] is not None and row['end'] >= since)]
    runs = [run for run in read_sources(reader, UNATTENDED, unattended_runs, coverage)
            if since <= run[0] <= until]
    terminal = defaultdict(list)
    for interval, failures in read_sources(reader, TERMINAL, terminal_failures, coverage):
        if interval[0] <= until and interval[1] >= since:
            terminal[interval].append(failures)
    return apt, runs, terminal, coverage
