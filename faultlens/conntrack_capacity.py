"""Bounded current conntrack capacity reads without enumerating flows."""
from datetime import datetime, timezone
import re

COUNT = '/proc/sys/net/netfilter/nf_conntrack_count'
LIMIT = '/proc/sys/net/netfilter/nf_conntrack_max'
NOTICE = 'Three short reads in the current network namespace. Occupancy alone cannot show packet drops, duration, an affected service or earlier conditions.'
FIRST_CHECK = 'If new connections are failing, look for conntrack table-full messages in the kernel log for the affected period.'


def read_value(sources, path, *, minimum):
    try:
        raw = sources.read(path, 32).strip(' \t\n')
    except (FileNotFoundError, KeyError):
        return None, 'source is absent'
    except PermissionError:
        return None, 'reading was denied'
    except OSError:
        return None, 'reading failed'
    except (UnicodeError, ValueError):
        return None, 'invalid or oversized source'
    if not re.fullmatch(r'[0-9]{1,10}', raw) or not minimum <= int(raw) <= 2**32 - 1:
        return None, 'invalid value'
    return int(raw), None


def sample(sources):
    old_limit, old_error = read_value(sources, LIMIT, minimum=1)
    count, count_error = read_value(sources, COUNT, minimum=0)
    new_limit, new_error = read_value(sources, LIMIT, minimum=1)
    reasons = []
    if count_error:
        reasons.append(f'Entry count {count_error}.')
    if limit_error := old_error or new_error:
        reasons.append(f'Capacity limit {limit_error}.')
    elif old_limit != new_limit:
        reasons.append('Capacity limit changed during the read.')
    return {'captured_at': datetime.now(timezone.utc).isoformat(), 'count': count,
            'limit_before': old_limit, 'limit_after': new_limit,
            'utilization_percent': round(count * 100 / new_limit, 2) if not reasons else None,
            'reasons': reasons}


def assess(samples):
    latest = samples[-1]
    usable = [row for row in samples if row['utilization_percent'] is not None]
    same_limit = len({row['limit_after'] for row in usable}) == 1
    near_limit = sum(row['count'] * 10 >= row['limit_after'] * 9 for row in usable)
    at_limit = sum(row['count'] >= row['limit_after'] for row in usable)
    if latest['utilization_percent'] is None:
        label = 'Current occupancy uncertain'
    elif latest['count'] >= latest['limit_after']:
        label = 'At or above the entry limit'
    elif latest['count'] * 10 >= latest['limit_after'] * 9:
        repeated = near_limit == len(samples) and same_limit
        label = 'Near the entry limit in all reads' if repeated else 'Near the entry limit in the latest read'
    else:
        label = 'Below the 90% review threshold in the latest read'
    return {'state': 'available' if len(usable) == len(samples) and same_limit else
            'partial' if usable or any(row['count'] is not None or row['limit_before'] is not None
                                       or row['limit_after'] is not None for row in samples) else 'unavailable',
            'assessment': label, 'samples': samples, 'source_paths': [COUNT, LIMIT],
            'near_limit_reads': near_limit, 'at_limit_reads': at_limit,
            'comparable_limits': same_limit if len(usable) > 1 else None,
            'scope': NOTICE, 'next_check': FIRST_CHECK}


def measurement(row):
    if row['utilization_percent'] is None:
        count = f"{row['count']} entries. " if row['count'] is not None else ''
        return count + ' '.join(row['reasons'])
    return f"{row['count']} / {row['limit_after']} entries ({row['utilization_percent']:g}%)"


def read_summary(report):
    usable = sum(row['utilization_percent'] is not None for row in report['samples'])
    if not usable:
        return 'No usable capacity reads.'
    text = (f"{report['near_limit_reads']} of {usable} usable reads at 90% or more. "
            f"{report['at_limit_reads']} at or above the limit.")
    missing = len(report['samples']) - usable
    if missing:
        text += f' Reads that could not be assessed: {missing}.'
    if report['comparable_limits'] is False:
        text += ' The reported limit differed between reads.'
    return text
