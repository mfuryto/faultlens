"""Historical disk identity from smartd and journaled kernel device links."""
from collections import defaultdict
import re

ATA_DISK = re.compile(r'(sd[a-z]{1,6})(?:[1-9][0-9]{0,8})?')
NVME_DISK = re.compile(r'(nvme[0-9]{1,8}n[1-9][0-9]{0,7})(?:p[1-9][0-9]{0,7})?')
WWN_LINK = re.compile(r'(?:/dev/)?disk/by-id/wwn-0x([0-9a-fA-F]{16})(?:-part[1-9][0-9]{0,8})?')
SYSFS_WWN = re.compile(r'(?:naa\.|0x|eui\.)([0-9a-fA-F]{16})')
REGISTRATION = re.compile(r'(?P<model>[^,\n]{1,80}), S/N:(?P<serial>[^,\n]{0,80}), '
                          r'(?:WWN:(?P<wwn>[0-9a-fA-F]-[0-9a-fA-F]{6}-[0-9a-fA-F]{9}), )?'
                          r'FW:[^,\n]{0,32}(?:, [^\n]{1,128})?')
INTERRUPTION = re.compile(r'(?:removed [A-Za-z0-9_ /-]{1,32} device: [^\n]{1,256}|'
                          r'reconnected [A-Za-z0-9_ /-]{1,32} device|'
                          r'open\(\) of [A-Za-z0-9_ /-]{1,32} device failed: [^\n]{1,256})')


def device_names(name):
    for pattern in (ATA_DISK, NVME_DISK):
        if match := pattern.fullmatch(name):
            return {name, match[1]}
    return {name}


def wwn(value):
    normalized = value.replace('-', '').lower()
    return '0x' + normalized if normalized not in {'0' * 16, 'f' * 16} else None


def sysfs_wwn(value):
    if (match := SYSFS_WWN.fullmatch(value or '')) and (number := wwn(match[1])):
        return 'eui.' + number[2:] if value.startswith('eui.') else number
    return None

def alias_identity(device):
    match = WWN_LINK.fullmatch(device)
    return {'wwn': number} if match and (number := wwn(match[1])) else {}


def serial_identity(serial, model):
    if (not isinstance(serial, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._+:/-]{0,79}', serial)
            or serial.lower() in {'unknown', 'none', 'n/a', 'not available', 'noserial'} or set(serial) == {'0'}):
        return {}
    identity = {'serial': serial}
    if isinstance(model, str) and re.fullmatch(r'[ -~]{1,80}', model) and model.strip():
        identity['model'] = model
    return identity


def registration(text):
    match = REGISTRATION.fullmatch(text)
    if not match:
        return None
    serial = match['serial'].strip()
    identity = serial_identity(serial, match['model'].strip())
    if match['wwn'] and (number := wwn(match['wwn'])):
        identity['wwn'] = number
    return identity


def kernel_observation(record, name):
    metadata = record['metadata']
    if (metadata['transport'] != 'kernel' or not metadata.get('kernel_device')
            or metadata.get('udev_sysname') != name):
        return []
    return [identity for link in metadata.get('udev_devlinks', []) if (identity := alias_identity(link))]


def relationship(left, right):
    """Require at least one shared ID and reject disagreement on any shared ID."""
    keys = left.keys() & right.keys() & {'wwn', 'serial'}
    if any(left[key] != right[key] for key in keys) or (
            'serial' in keys and left.get('model') and right.get('model') and left['model'] != right['model']):
        return 'different'
    return 'same' if keys else 'unknown'


def observation_times(evidence):
    return evidence['reference']['monotonic_us']


def summarize(rows):
    identity = {}
    for row in rows:
        if relationship(identity, row['identity']) == 'different':
            return {'status': 'Uncertain', 'identifiers': {}, 'evidence': rows[:4]}
        identity.update(row['identity'])
    return {'status': 'Identified' if identity else 'Unknown', 'identifiers': identity, 'evidence': rows[:4]}


class History:
    def __init__(self):
        self.observations = defaultdict(list)

    def add(self, name, evidence, identities):
        for identity in identities:
            self.observations[name].append({**evidence, 'identity': identity})

    def at(self, name, event, *, smartd=False):
        when = observation_times(event)
        observations = defaultdict(list)
        for label in device_names(name):
            for row in self.observations.get(label, ()):
                timestamp = observation_times(row)
                if timestamp <= when:
                    observations[timestamp].append(row)
        if not observations:
            return summarize([])
        latest = max(observations)
        rows = observations.pop(latest)
        if any(not row['identity'] for row in rows) or any(
                row['smartd_pid'] and observation_times(row) == when and row['reference'] != event['reference'] for row in rows):
            return {'status': 'Uncertain', 'identifiers': {}, 'evidence': rows[:4]}
        if smartd and any(row.get('smartd_pid') and row['smartd_pid'] != event.get('smartd_pid') for row in rows):
            return {'status': 'Uncertain', 'identifiers': {}, 'evidence': rows[:4]}
        result = summarize(rows)
        if result['status'] != 'Identified':
            return result
        # Recover a serial from an earlier observation that shares the current WWN.
        # Stop at an interruption or at any observation that cannot be joined.
        for timestamp in sorted(observations, reverse=True):
            if {'wwn', 'serial'} <= result['identifiers'].keys():
                break
            if any(not row['identity'] for row in observations[timestamp]):
                break
            earlier = summarize(observations[timestamp])
            if relationship(result['identifiers'], earlier['identifiers']) != 'same':
                break
            previous = result['identifiers']
            result['identifiers'] = {**earlier['identifiers'], **previous}
            if result['identifiers'] != previous:
                result['evidence'] = (result['evidence'] + earlier['evidence'])[:4]
        return result

    def compare(self, name, event, report_name, report, *, smartd=False):
        current = self.at(name, event)
        earlier = self.at(report_name, report, smartd=smartd)
        explicit = alias_identity(report_name)
        before = earlier['identifiers']
        if explicit:
            if relationship(explicit, before) == 'different':
                return 'uncertain', {}
            before = {**before, **explicit}
        match = relationship(current['identifiers'], before)
        if current['status'] == 'Uncertain' or earlier['status'] == 'Uncertain':
            return 'uncertain', before
        if match == 'same' and not device_names(name) & device_names(report_name):
            if not before.get('wwn') or before['wwn'] != current['identifiers'].get('wwn'):
                return 'unknown', before
        if match != 'unknown':
            return match, before
        left, right = sorted((observation_times(event), observation_times(report)))
        if any(left < observation_times(row) <= right for label in device_names(name)
               for row in self.observations.get(label, ())):
            return 'uncertain', before
        return 'unknown', before
