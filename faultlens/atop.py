"""Normalize selected Atop system records and report possible temporal overlap only."""
from datetime import datetime, timezone
import hashlib
import re

from .coverage import sample_coverage
from .journal import CLOCK_MAPPING_TOLERANCE_US, MAX_REALTIME_US
from .parsers import counters
from .recordings import recording_date

MAX_SAMPLES = 256
MAX_CORRELATIONS = 500
WINDOW_SECONDS = 7200
MAX_OUTPUT_BYTES = 262144


def _sample(rows, reset):
    cpu, memory, swap = rows['CPU'], rows['MEM'], rows['SWP']
    if len(cpu) < 11 or len(memory) < 4 or len(swap) < 3:
        raise ValueError('Incomplete resource fields')
    verified = counters(cpu[:11])
    hz, count = verified[:2]
    ticks = verified[2:10]  # guest is already included in user/nice.
    page, total, free, cache = counters(memory[:4])
    swap_page, swap_total, swap_free = counters(swap[:3])
    if (not 1 <= hz <= 1000000 or not 1 <= count <= 65536 or page != swap_page
            or not 512 <= page <= 1048576 or page & (page - 1)
            or total == 0 or free > total or cache > total or swap_free > swap_total):
        raise ValueError('Inconsistent resource measurements')
    total_ticks = sum(ticks)
    def percent(value):
        return None if reset or total_ticks == 0 else round(100 * value / total_ticks, 2)
    return {'since_boot': reset, 'logical_cpus': count,
            'cpu_busy_percent': percent(total_ticks - ticks[3] - ticks[4]),
            'cpu_execution_percent': percent(total_ticks - ticks[3] - ticks[4] - ticks[7]),
            'cpu_idle_percent': percent(ticks[3]),
            'cpu_iowait_percent': percent(ticks[4]),
            'cpu_steal_percent': percent(ticks[7]),
            'memory_total_bytes': total * page,
            'memory_free_bytes': free * page, 'memory_cache_bytes': cache * page,
            'swap_total_bytes': swap_total * page, 'swap_used_bytes': (swap_total - swap_free) * page}


def samples(text: str, *, extended=False) -> list[dict]:
    from .recorded_cgroups import MAX_CGROUP_ROWS, membership
    from .resource_history import LABELS, MAX_ROWS, normalize, validate_row
    if type(extended) is not bool:
        raise ValueError('Invalid resource profile')
    if len(text.encode('utf-8')) > MAX_OUTPUT_BYTES:
        raise ValueError('Atop output exceeds limit')
    result, rows, reset, header, host, extra = [], {}, False, None, None, []
    native_records, cgroups = [], []
    for line in text.splitlines():
        if not line.strip():
            continue
        if line == 'RESET':
            if rows or extra or cgroups or reset:
                raise ValueError('Unexpected reset boundary')
            reset = True
            native_records.append(line)
            continue
        if line == 'SEP':
            if set(rows) != {'CPU', 'MEM', 'SWP'} or len(result) >= MAX_SAMPLES:
                raise ValueError('Incomplete or excessive samples')
            timestamp, interval = header
            if result and timestamp <= result[-1]['timestamp_s']:
                raise ValueError('Ambiguous resource clock order')
            value = _sample(rows, reset)
            value['recorded_hostname'] = host
            value['source_records'] = native_records + [line]
            if extended:
                page = int(rows['MEM'][0])
                cgroup_data = membership(cgroups, page) if cgroups else None
                direct_readings = (cgroup_data or {}).get('measurements', {}).values()
                usable_cgroup = any(any(metric is not None for metric in row.values()) for row in direct_readings)
                value['extended'] = normalize(extra, reset=reset, interval=interval,
                    hz=int(rows['CPU'][0]), page=page, allow_missing_process_halves=usable_cgroup)
                if cgroup_data is not None:
                    value['extended']['cgroups'] = cgroup_data
            value.update(sample_index=len(result), timestamp_s=timestamp, interval_s=interval)
            result.append(value)
            rows, reset, header = {}, False, None
            extra = []
            native_records, cgroups = [], []
            continue
        fields = line.split()
        allowed = {'CPU', 'MEM', 'SWP'} | (LABELS | {'CGR'} if extended else set())
        if (not fields or fields[0] not in allowed or len(fields) < 6
                or (fields[0] != 'CGR' and not 9 <= len(fields) <= 64)):
            raise ValueError('Unsupported Atop record')
        label, identity, epoch, date, clock, period = fields[:6]
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,252}', identity):
            raise ValueError('Invalid source identity')
        timestamp, interval = counters([epoch, period])
        if timestamp > 253402300799 or interval > timestamp or (not reset and not 1 <= interval <= 86400):
            raise ValueError('Invalid sample time')
        expected = datetime.fromtimestamp(timestamp, timezone.utc)
        if date.replace('-', '/') != expected.strftime('%Y/%m/%d') or clock != expected.strftime('%H:%M:%S'):
            raise ValueError('Inconsistent UTC header')
        if label in rows or (header is not None and header != (timestamp, interval)) or (host is not None and host != identity):
            raise ValueError('Mixed or duplicate sample metadata')
        if label == 'CGR':
            # An unusable optional membership table leaves process measurements available.
            if len(cgroups) <= MAX_CGROUP_ROWS:
                cgroups.append(fields[6:] if len(cgroups) < MAX_CGROUP_ROWS else ())
            host, header = identity, (timestamp, interval)
            continue
        if label in LABELS:
            if len(extra) >= MAX_ROWS:
                raise ValueError('Extended resource row limit')
            extra.append((label, validate_row(label, fields[6:])))
        elif not all(re.fullmatch(r'-?[0-9]{1,20}', field) for field in fields[6:]):
            raise ValueError('Non-numeric resource fields')
        host, header = identity, (timestamp, interval)
        if label not in LABELS:
            rows[label] = fields[6:]
        native_records.append(line)
    if rows or extra or cgroups or reset:
        raise ValueError('Truncated sample')
    return result


def window_boundary(output: bytearray, end: int, *, extended=False):
    """Stop only after a complete, strictly validated sample crosses the window end."""
    position = output.rfind(b'\nSEP\n')
    if position < 0:
        return None
    boundary = position + len(b'\nSEP\n')
    values = samples(output[:boundary].decode('utf-8', errors='strict'), extended=extended)
    return boundary if values and values[-1]['timestamp_s'] >= end else None


def replay_window(data, records, inquiry_window):
    if inquiry_window is None:
        end=records[-1].realtime_us//1000000+WINDOW_SECONDS//2
        return max(0,end-WINDOW_SECONDS),end,False

    timestamps=[finding['evidence'][0]['realtime_us'] for finding in data['findings']
                if finding['severity'] in {'warning','critical'}]
    anchor=(max(timestamps) if timestamps else records[-1].realtime_us)//1000000
    since,until=inquiry_window
    if since is None or until is None:
        end=min(anchor+WINDOW_SECONDS//2,MAX_REALTIME_US//1000000)
        return max(0,end-WINDOW_SECONDS),end,False
    start,end=since//1000000,until//1000000
    if end-start<=WINDOW_SECONDS:
        return start,end,False
    start=max(start,min(anchor-WINDOW_SECONDS//2,end-WINDOW_SECONDS))
    return start,start+WINDOW_SECONDS,True


def attach(data: dict, records, runner, date: str, *, extended=False, inquiry_window=None):
    recording_date(date)
    output = {'state': 'unavailable', 'recording_date': date, 'samples': [], 'correlations': [],
              'host_identity': 'unverified', 'boot_identity': 'unverified',
              'correlation_limit_reached': False, 'coverage': None,
              'limitations': ['Wall-clock overlap is Possible only; it does not verify host/boot identity or a cause.',
                              'Memory free/cache are snapshots, not MemAvailable or evidence of memory pressure.',
                              'RESET CPU aggregates are excluded; input authenticity and complete coverage are not established.']}
    output['limitations'].extend([
        'CPU percentages are aggregate tick shares over each recorded interval, not instantaneous peaks or per-CPU measurements.',
        'Legacy CPU busy includes steal; CPU execution excludes idle, iowait and steal. Guest ticks are not counted twice.',
        'Iowait accounting is imperfect and can decrease; its share is not disk utilization, latency or proof of storage failure.',
        'Steal is reported involuntary wait, not proof of provider contention or the cause of an incident.'])
    output['profile'] = 'extended' if extended else 'basic'
    if extended:
        output['limitations'].extend([
            'Extended disk/network counters describe reported rows only; virtual layers can double-count the same activity.',
            'Recorded host/device/interface names, process IDs/names, wait channels and source lines are available locally; they do not verify current identity or causality.',
            'Atop -Z renders spaces in process names/wait channels as underscores. Process command lines are not collected. Optional cgroup PID membership comes from the same recording sample.',
            'Thread, exited and RESET resource rows remain inspectable but are labeled and excluded from interval process aggregates.',
            'Process sums exclude thread and exited-process resources; exited rows remain counted separately. Resident memory can count shared pages repeatedly.',
            'Process coverage depends on the recording and accounting support; no rows or zero values do not prove no activity.',
            'Extended layout compatibility is deliberately narrow. Larger process sets can exceed limits; no automatic broader retry is attempted.'])
    if inquiry_window is not None: output['recordings']=[]
    data['atop'] = output
    if not records:
        output['reason'] = 'journal_scope_unavailable'
        return
    offsets = [record.realtime_us - record.monotonic_us for record in records]
    if max(offsets) - min(offsets) > CLOCK_MAPPING_TOLERANCE_US:
        output['reason'] = 'ambiguous_journal_clock_mapping'
        return
    start,end,clipped=replay_window(data,records,inquiry_window)
    output.update(window_start_s=start,window_end_s=end)
    dates=[date]
    if inquiry_window is None:
        output['limitations'].append('One explicit recording is examined around the last journal record. Coverage can stop at midnight or at a missing adjacent recording.')
    else:
        # Daily recording filenames follow the host calendar. The native replay
        # and normalized sample timestamps use UTC.
        try:
            dates=list(dict.fromkeys(recording_date(datetime.fromtimestamp(value).strftime('%Y%m%d'))
                                     for value in (start,end)))
        except (ValueError,OverflowError,OSError):
            output['reason']='unsupported_recording_calendar'
            return
        output['window_clipped']=clipped
        output['limitations'].append('Search at most two local calendar dates within one two-hour replay window. Custom rotation and recorder time zones may differ.')
        if clipped:
            output['limitations'].append('The requested inquiry exceeded two hours. Replay covers a bounded window around the latest retained warning or critical finding, or the last retained record.')
    start_us,end_us=start*1000000,end*1000000
    if inquiry_window is not None:
        since,until=inquiry_window
        if since is not None: start_us=max(start_us,since)
        if until is not None and not clipped: end_us=until
        output['limitations'].append('A recorded interval can overlap the replay window while its sample ends later. Sample measurements describe the original interval or sample end.')
    read=runner.read_atop_extended if extended else runner.read_atop
    retained={}
    captured_bytes=0
    digest=hashlib.sha256()
    for filename in dates:
        result=read(filename,start,end)
        source={'date':filename,'state':'unavailable','command_state':result.state,'reason':None,'samples_retained':0}
        if inquiry_window is not None: output['recordings'].append(source)
        if result.state not in {'completed','window_complete'} or (result.state=='completed' and result.returncode!=0):
            source['reason']={'recording_missing':'recording_missing','missing':'atop_tool_missing',
                              'permission_denied':'recording_permission_denied'}.get(result.state,'recording_collection_unavailable')
            continue
        try:
            payload=result.stdout.encode()
            captured_bytes+=len(payload)
            if captured_bytes>MAX_OUTPUT_BYTES:
                source['reason']='combined_replay_limit'
                continue
            parsed=samples(result.stdout,extended=extended)
            if inquiry_window is None:
                values=[sample for sample in parsed if start<=sample['timestamp_s']<=end]
            else:
                values=[sample for sample in parsed if sample['timestamp_s']*1000000>=start_us
                        and (sample['timestamp_s']-(0 if sample['since_boot'] else sample['interval_s']))*1000000<=end_us]
            if not values:
                source['reason']='no_samples_in_window'
                continue
            if retained and values[0]['recorded_hostname']!=next(iter(retained.values()))['recorded_hostname']:
                raise ValueError('Recordings report different hosts')
            additions={}
            for value in values:
                timestamp=value['timestamp_s']
                if timestamp in retained:
                    if value['source_records']!=retained[timestamp]['source_records']:
                        raise ValueError('Conflicting samples at the same timestamp')
                else:
                    if inquiry_window is not None: value['recording_date']=filename
                    additions[timestamp]=value
            if len(retained)+len(additions)>MAX_SAMPLES:
                source['reason']='combined_replay_limit'
                continue
        except (ValueError,OverflowError,OSError):
            source['reason']='unsupported_or_ambiguous_samples'
            continue
        retained.update(additions)
        if inquiry_window is not None:
            digest.update(len(payload).to_bytes(8,'big'))
        digest.update(payload)
        source.update(state='available',samples_retained=len(additions))
        output['collection_state']=result.state
    if not retained:
        output['reason']=source['reason'] if len(dates)==1 else 'no_usable_recording_dates'
        return
    values=[retained[timestamp] for timestamp in sorted(retained)]
    for index,value in enumerate(values):
        value['sample_index']=index
    partial=any(item['state']!='available' for item in output.get('recordings',[]))
    output.update(state='partial' if partial else 'available',samples=values,
                  coverage=sample_coverage(values, window=(start, end) if inquiry_window is not None else None),
                  output_sha256=digest.hexdigest())
    for index, finding in enumerate(data['findings']):
        event = finding['evidence'][0]['realtime_us']
        if inquiry_window is not None and not start_us<=event<=end_us:
            continue
        for value in values:
            if (not value['since_boot'] and (value['timestamp_s'] - value['interval_s']) * 1000000
                    < event <= value['timestamp_s'] * 1000000):
                if len(output['correlations']) >= MAX_CORRELATIONS:
                    output['correlation_limit_reached'] = True
                    attach_baselines(output, read, extended_inquiry=inquiry_window is not None and extended)
                    return
                output['correlations'].append({'finding_index': index, 'sample_index': value['sample_index'],
                    'confidence': 'Possible', 'relationship': 'wall_clock_interval_overlap', 'cause_confidence': 'Unknown',
                    'limitation': 'CPU is an interval average; memory/swap snapshots are at the sample end, not necessarily the event time.'})
    attach_baselines(output, read, extended_inquiry=inquiry_window is not None and extended)


def attach_baselines(output, read, *, extended_inquiry):
    from .recorded_baselines import evaluate

    output['baseline'] = evaluate(output)
    if extended_inquiry:
        from .process_baselines import evaluate_processes
        from .workload_baselines import evaluate_days

        daily = evaluate_days(output, read)
        output['process_baseline'] = daily.pop('process_baseline', None) or evaluate_processes(output)
        output['service_resource_history'] = daily.pop('service_resource_history', [])
        output['multi_day_baseline'] = daily
