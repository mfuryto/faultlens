"""Decode bounded, explicitly requested sadf reports without attributing a cause."""

from bisect import bisect_right
from datetime import datetime, time, timedelta, timezone
import json
import math
import re

from .coverage import sample_coverage
from .journal import reject_constant, unique_object
from .resource_history import token

WINDOW_SECONDS = 7200
PRELUDE_SECONDS = 900
MAX_BYTES = 512 * 1024
MAX_SAMPLES = 128
MAX_READS = 3
MAX_IDENTITIES = 64
LIMIT = ('Sysstat describes recorded host intervals. Host, boot and device identity remain unverified. '
         'It can observe the same host counters as Atop and is shown separately. Missing fields are not zero.')
STATES = {
    'missing': 'sadf unavailable', 'recording_missing': 'Recording missing',
    'permission_denied': 'Access denied', 'timeout': 'Replay timed out',
    'output_limit': 'Replay output limit reached', 'unavailable': 'Replay unavailable',
}
FAMILIES = ('cpu', 'memory', 'swap', 'disk', 'network', 'pressure')


def utc_epoch(fields):
    if not isinstance(fields, dict) or not (fields.get('tz') == 'UTC' or
            ('tz' not in fields and type(fields.get('utc')) is int and fields['utc'] == 1)):
        raise ValueError('Missing UTC timestamp')
    value = f"{fields.get('date')} {fields.get('time')}"
    if not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}', value):
        raise ValueError('Unsupported timestamp')
    return int(datetime.strptime(value, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp())


def metrics(row, fields):
    values = {}
    if isinstance(row, dict):
        for source, key, ceiling in fields:
            value = row.get(source)
            if type(value) in {int, float} and 0 <= value <= ceiling and math.isfinite(value):
                values[key] = value
    return values


def device_rows(rows, name, fields):
    if not isinstance(rows, list) or len(rows) > MAX_IDENTITIES:
        return {}
    observed = {}
    for row in rows:
        identity = row.get(name) if isinstance(row, dict) else None
        try:
            identity = token(identity) if isinstance(identity, str) else None
        except ValueError:
            continue
        if identity is None:
            continue
        if identity in observed:
            return {}
        observed[identity] = metrics(row, fields)
    return {name: values for name, values in observed.items() if values}


def sample_metrics(row):
    bound = 10**18
    cpu_rows = row.get('cpu-load')
    totals = [item for item in cpu_rows if isinstance(item, dict) and item.get('cpu') == 'all'
              ] if isinstance(cpu_rows, list) else []
    cpu = metrics(totals[0], (('idle', 'idle_percent', 100), ('iowait', 'iowait_percent', 100),
                              ('steal', 'steal_percent', 100))) if len(totals) == 1 else {}
    if len(cpu) == 3:
        execution = 100 - sum(cpu.values())
        if execution >= -0.03:
            cpu['execution_percent'] = round(max(0, execution), 2)
    memory = metrics(row.get('memory'), (('avail', 'available_kib', bound),
                                        ('memused-percent', 'used_percent', 100)))
    swap = metrics(row.get('swap-pages'), (('pswpin', 'pages_in_per_s', bound), ('pswpout', 'pages_out_per_s', bound)))
    swap_capacity = (('swpused', 'used_kib', bound), ('swpused-percent', 'used_percent', 100))
    swap.update(metrics(row.get('memory'), swap_capacity))
    swap.update(metrics(row.get('swap-memory'), swap_capacity))
    swap.update(metrics(row.get('swap'), swap_capacity))
    disk = device_rows(row.get('disk'), 'disk-device', (('await', 'await_ms', bound),
                       ('util-percent', 'utilization_percent', 100), ('rkB', 'read_kib_per_s', bound),
                       ('wkB', 'write_kib_per_s', bound)))
    network = row.get('network')
    network = network if isinstance(network, dict) else {}
    interfaces = device_rows(network.get('net-dev'), 'iface', (('rxkB', 'receive_kib_per_s', bound),
                             ('txkB', 'transmit_kib_per_s', bound)))
    errors = device_rows(network.get('net-edev'), 'iface', (
        ('rxerr', 'receive_errors_per_s', bound), ('txerr', 'transmit_errors_per_s', bound),
        ('rxdrop', 'receive_drops_per_s', bound), ('txdrop', 'transmit_drops_per_s', bound)))
    for name, values in errors.items():
        interfaces.setdefault(name, {}).update(values)
    psi = row.get('psi')
    psi = psi if isinstance(psi, dict) else {}
    pressure = {}
    for group in ('cpu', 'mem', 'io'):
        values = metrics(psi.get('psi-' + group), (('some_avg', 'some_percent', 100),
                                                   ('full_avg', 'full_percent', 100)))
        if values:
            pressure[group] = values
    values = dict(cpu=cpu, memory=memory, swap=swap, disk=disk, network=interfaces, pressure=pressure)
    return {name: result for name, result in values.items() if result}


def parse(raw, date, start, end):
    if len(raw.encode()) > MAX_BYTES:
        raise ValueError('Sysstat output limit')
    root = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    host, = root['sysstat']['hosts']
    file_date = datetime.strptime(host['file-date'], '%Y-%m-%d').date()
    expected = datetime.strptime(date, '%Y%m%d').date()
    # The file header and daily filename may use different timezones.
    if abs((file_date - expected).days) > 1:
        raise ValueError('A rotating Sysstat filename contains a different date')
    identity = host['nodename']
    if not isinstance(identity, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,252}', identity):
        raise ValueError('Unsupported recorded hostname')
    records = host.get('statistics', [])
    boots = host.get('restarts', [])
    if not isinstance(records, list) or not isinstance(boots, list) or max(len(records), len(boots)) > MAX_SAMPLES:
        raise ValueError('Unsupported Sysstat sample count')
    resets = sorted({utc_epoch(row['boot']) for row in boots})
    retained = []
    previous = None
    for row in records:
        stamp = utc_epoch(row['timestamp'])
        if previous is not None and stamp <= previous:
            raise ValueError('Ambiguous Sysstat clock order')
        previous = stamp
        interval = row['timestamp'].get('interval')
        if not start <= stamp <= end or type(interval) is not int or not 0 < interval <= min(86400, stamp):
            continue
        boundary = bisect_right(resets, stamp)
        if boundary and resets[boundary - 1] > stamp - interval:
            continue
        if observed := sample_metrics(row):
            retained.append({'timestamp_s': stamp, 'interval_s': interval, 'since_boot': False,
                             'recording_date': date, 'measurements': observed})
    return identity, retained, [stamp for stamp in resets if start <= stamp <= end]


def windows(start, end):
    from .workload_baselines import local_timestamp

    while start <= end:
        wall = datetime.fromtimestamp(start)
        midnight = local_timestamp(datetime.combine(wall.date() + timedelta(days=1), time.min))
        if midnight is None or midnight <= start:
            raise ValueError('Ambiguous recording calendar')
        utc_midnight = (start // 86400 + 1) * 86400
        last = min(end, midnight - 1, utc_midnight - 1)
        yield wall.strftime('%Y%m%d'), start, last
        start = last + 1


def collect(runner, start_us, end_us):
    report = {'state': 'unavailable', 'samples': [], 'recordings': [], 'limit': LIMIT}
    if start_us is None or end_us is None:
        return {**report, 'reason': 'Select a period to replay Sysstat history.'}
    start, end = (start_us + 999999) // 1000000, end_us // 1000000
    clipped = end - start > WINDOW_SECONDS
    start = max(start, end - WINDOW_SECONDS)
    report.update(window_start_s=start, window_end_s=end, window_clipped=clipped)
    try:
        parts = list(windows(start, end))
    except (ValueError, OSError, OverflowError):
        return {**report, 'reason': 'The selected period could not be mapped to Sysstat recording dates.'}
    if not parts or len(parts) > MAX_READS:
        return {**report, 'reason': 'The selected period has no supported bounded Sysstat replay window.'}
    reader = getattr(runner, 'read_sysstat', None)
    if reader is None:
        return {**report, 'reason': 'Sysstat replay source is unavailable.'}
    samples, resets = report['samples'], set()
    hostname, size = None, 0
    for date, first, last in parts:
        source = {'date': date, 'start_s': first, 'end_s': last, 'samples_retained': 0}
        report['recordings'].append(source)
        if size >= MAX_BYTES or len(samples) >= MAX_SAMPLES:
            source['state'] = 'Combined replay limit reached'
            continue
        prelude = max(first - PRELUDE_SECONDS, first // 86400 * 86400)
        result = reader(date, prelude, last)
        if result.state != 'completed' or result.returncode != 0:
            source['state'] = STATES.get(result.state, 'Recording rejected by sadf')
            if result.state == 'missing':
                break
            continue
        try:
            size += len(result.stdout.encode())
            if size > MAX_BYTES:
                source['state'] = 'Combined replay limit reached'
                continue
            host, values, markers = parse(result.stdout, date, first, last)
            if hostname is not None and hostname != host:
                source['state'] = 'Recording host label differs'
                continue
            if resets:
                last_restart = max(resets)
                values = [row for row in values if row['timestamp_s'] - row['interval_s'] >= last_restart]
            if len(samples) + len(values) > MAX_SAMPLES:
                source['state'] = 'Combined replay limit reached'
                continue
        except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
            source['state'] = 'Unsupported, stale or ambiguous recording'
            continue
        hostname = host
        samples.extend(values)
        resets.update(markers)
        source.update(state='Read' if values else 'No usable samples in window', samples_retained=len(values))
    if not samples:
        return {**report, 'reason': 'No usable Sysstat intervals were retained.'}
    for index, row in enumerate(samples):
        row['sample_index'] = index
    counts = {key: sum(key in row['measurements'] for row in samples) for key in FAMILIES}
    coverage = sample_coverage(samples, window=(start, end))
    complete = (all(source['state'] == 'Read' for source in report['recordings']) and
                coverage['replay_window']['covered_seconds'] == end - start and all(n == len(samples) for n in counts.values())
                and not clipped and not resets)
    return {**report, 'state': 'available' if complete else 'partial', 'recorded_hostname': hostname,
            'reason': f'{len(samples)} retained Sysstat intervals.', 'coverage': coverage,
            'measurement_coverage': counts, 'restart_markers_s': sorted(resets)}


def detail(source):
    from .presentation import duration
    from .recording_presentation import utc_time

    view = {'Evidence': source['reason'], 'Limits': source['limit']}
    if 'window_start_s' in source:
        view['Replay window (UTC)'] = f"{utc_time(source['window_start_s'])} to {utc_time(source['window_end_s'])}"
    if source.get('window_basis'):
        view['Replay basis'] = source['window_basis']
    if source.get('window_clipped'):
        view['Window limit'] = 'Only the last two hours of the selected period were examined.'
    if source['recordings']:
        view['Recordings'] = [day['date'] + ' | ' + day['state'] for day in source['recordings']]
    if coverage := source.get('coverage'):
        window = coverage['replay_window']
        view['Reported interval coverage'] = (f"{duration(window['covered_seconds'])} of "
                                              f"{duration(window['requested_seconds'])}")
        view['Measurement coverage'] = [f'{name.upper() if name == "cpu" else name.capitalize()} | '
                                       f'{count} of {len(source["samples"])} intervals'
                                       for name, count in source['measurement_coverage'].items()]
        if source['restart_markers_s']:
            view['Restart markers (UTC)'] = [utc_time(stamp) for stamp in source['restart_markers_s']]
    return view


def sample_detail(sample):
    from .recording_presentation import utc_time

    measurements = sample['measurements']
    view = {'Interval end (UTC)': utc_time(sample['timestamp_s']), 'Interval seconds': sample['interval_s'],
            'Recording date': sample['recording_date']}
    labels = {
        'execution_percent': 'CPU execution (%)', 'idle_percent': 'CPU idle (%)',
        'iowait_percent': 'CPU I/O wait (%)', 'steal_percent': 'CPU steal (%)',
        'available_kib': 'Available RAM (KiB)', 'used_percent': 'Used (%)', 'used_kib': 'Used swap (KiB)',
        'pages_in_per_s': 'Pages in/s', 'pages_out_per_s': 'Pages out/s', 'await_ms': 'I/O latency (ms)',
        'utilization_percent': 'I/O utilization (%)', 'read_kib_per_s': 'Read KiB/s',
        'write_kib_per_s': 'Write KiB/s', 'receive_kib_per_s': 'Receive KiB/s', 'transmit_kib_per_s': 'Transmit KiB/s',
        'receive_errors_per_s': 'Receive errors/s', 'transmit_errors_per_s': 'Transmit errors/s',
        'receive_drops_per_s': 'Receive drops/s', 'transmit_drops_per_s': 'Transmit drops/s',
        'some_percent': 'Some stall time (%)', 'full_percent': 'Full stall time (%)',
    }
    for family in FAMILIES:
        if family not in measurements:
            continue
        values = measurements[family]
        if family in {'disk', 'network', 'pressure'}:
            view[family.capitalize()] = [name + ' | ' + ' | '.join(f'{labels[key]} {value:g}' for key, value in row.items())
                                         for name, row in values.items()]
        else:
            view[family.upper() if family == 'cpu' else family.capitalize()] = [
                f'{labels[key]} {value:g}' for key, value in values.items()]
    return view
