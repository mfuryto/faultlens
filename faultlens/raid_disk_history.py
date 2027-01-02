"""Historical SMART and NVMe journal reports, independent of today's disk health."""
import re

from .journal import SMARTD_EXECUTABLES
from .raid_identity import ATA_DISK, NVME_DISK, INTERRUPTION, registration

CONTROLLER = re.compile(r'nvme[0-9]{1,8}')
SMART_MESSAGE = re.compile(r'Device: /dev/([A-Za-z0-9_.:+/-]{1,160})(?: \[[A-Za-z0-9_ /-]{1,24}\])?, (.+)')
PENDING = re.compile(r'([0-9]{1,19}) ((?:Currently|Total) unreadable \(pending\) sectors|'
                     r'(?:Offline|Total offline) uncorrectable sectors)(?: \(changed [+-][0-9]{1,19}\))?')
COUNTER = re.compile(r'(ATA error count increased|Self-Test Log error count increased|'
                     r'SMART/Health value: Media and Data Integrity Errors changed) '
                     r'from ([0-9]{1,20}) to ([0-9]{1,20})')
CRITICAL = re.compile(r'Critical Warning \(0x([0-9a-fA-F]{2})\): [^\n]{1,200}')
NVME_MEDIA = re.compile(NVME_DISK.pattern + r': [^\n]{1,80}\(0x[0-9a-f]+\) @ LBA [0-9]{1,20}, '
                        r'[0-9]{1,10} blocks, [^\n]{1,100} \(sct 0x2 / sc 0x[0-9a-f]+\)(?: [A-Z ]{0,12})?')
NVME_TIMEOUT = re.compile(r'(?:nvme )?(nvme[0-9]{1,8}): I/O [0-9]{1,10}'
                           r'(?: \([A-Za-z0-9_-]{1,24}\))? QID [0-9]{1,10} timeout, '
                           r'(?:reset controller|aborting|disable controller)')
BEFORE_US = 30 * 60 * 1_000_000
AFTER_US = 2 * 60 * 1_000_000
CURRENT_SCOPE = ('Current health is a separate read of the disk currently assigned to the named member. '
                 'A matching device name or a current SMART result cannot establish the historical disk identity.')


def smartd_sender(metadata):
    return (metadata['transport'] in {'syslog', 'journal', 'stdout'} and metadata['uid'] == '0'
            and metadata['comm'] == 'smartd' and metadata.get('runtime_executable') in SMARTD_EXECUTABLES)


def smartd_observation(record):
    metadata = record['metadata']
    if (not smartd_sender(metadata) or not re.fullmatch(r'[1-9][0-9]{0,9}', metadata['pid'])
            or not (match := SMART_MESSAGE.fullmatch(record['message'].removesuffix('\n')))):
        return None
    device, text = match.groups()
    if INTERRUPTION.fullmatch(text):
        return device, {}
    identity = registration(text)
    return (device, identity) if identity is not None else None


def smart_warning(text):
    if text == 'FAILED SMART self-check. BACK UP DATA NOW!' or re.fullmatch(
            r'Failed SMART usage Attribute: [0-9]{1,3} [A-Za-z0-9_-]{1,80}\.', text):
        return 'SMART health warning'
    if (match := PENDING.fullmatch(text)) and int(match[1]) > 0:
        return 'SMART sector warning'
    if (match := COUNTER.fullmatch(text)) and int(match[2]) < int(match[3]) < 2**64:
        return {'ATA error count increased': 'SMART ATA error increase',
                'Self-Test Log error count increased': 'SMART self-test errors',
                'SMART/Health value: Media and Data Integrity Errors changed': 'NVMe media errors increased'}[match[1]]
    if re.fullmatch(r'new Self-Test Log error at hour timestamp [0-9]{1,20}', text):
        return 'SMART self-test error'
    if (match := CRITICAL.fullmatch(text)) and int(match[1], 16):
        return 'NVMe critical warning'
    return None


def report(record):
    """Recognize only bounded signatures with the appropriate journal sender."""
    metadata = record['metadata']
    message = record['message'].removesuffix('\n')
    if smartd_sender(metadata) and (match := SMART_MESSAGE.fullmatch(message)):
        device, warning = match.groups()
        if kind := smart_warning(warning):
            return 'health_error', kind, device
    if metadata['transport'] == 'kernel':
        if match := NVME_MEDIA.fullmatch(message):
            return 'health_error', 'NVMe namespace media error', match[1]
        if match := NVME_TIMEOUT.fullmatch(message):
            return 'health_error', 'NVMe controller timeout', match[1]
    return None


def label_strength(member, device):
    if member == device:
        return 'member_name'
    for pattern in (ATA_DISK, NVME_DISK):
        match = pattern.fullmatch(member)
        if match and match[1] == device:
            return 'parent_name'
    # Controller and namespace numbering need not describe the same path.
    if NVME_DISK.fullmatch(member) and CONTROLLER.fullmatch(device) and member.startswith(device + 'n'):
        return 'controller_label'
    return None


def assess(member, event, warnings, identities, *, limit):
    if not member:
        return {'status': 'Unknown', 'reason': 'The journal did not establish one member for this RAID event.',
                'reports': [], 'evidence_truncated': False}
    event_stamp = event['reference']['monotonic_us']
    candidates = []
    aliases = False
    excluded = 0
    for kind, device, evidence in warnings:
        delta = evidence['reference']['monotonic_us'] - event_stamp
        if not -BEFORE_US <= delta <= AFTER_US:
            continue
        strength = label_strength(member, device)
        relation, identifiers = identities.compare(member, event, device, evidence, smartd=evidence['smartd'])
        if relation in {'different', 'uncertain'} and strength:
            excluded += 1
        elif (relation == 'same' and strength != 'controller_label') or strength:
            candidates.append({**evidence, 'kind': kind, 'device': device,
                               'match': 'stable_identity' if relation == 'same' and strength != 'controller_label' else strength,
                               'identifiers': identifiers,
                               'timing': 'before' if delta < 0 else 'after' if delta > 0 else 'tied'})
        elif device.startswith(('disk/by-id/', 'disk/by-path/')):
            aliases = True
    preceding = [row for row in candidates if row['timing'] == 'before' and row['match'] != 'controller_label']
    ids = {}
    for row in candidates:
        if row['block_id'] and row['match'] != 'controller_label':
            ids.setdefault(row['device'], set()).add(row['block_id'])
    if any(len(values) > 1 for values in ids.values()):
        status, reason = 'Uncertain', 'The same name appears with conflicting kernel block-device IDs.'
    elif any(row['match'] == 'stable_identity' for row in preceding):
        status, reason = 'Supported', ('The historical disk identifiers agree with a preceding report. '
                                       'This links the report to the disk without establishing the cause of the RAID event.')
    elif preceding:
        status, reason = 'Possible', ('A preceding journal report names the member or its apparent parent disk '
                                      'in the same boot. The name does not establish historical hardware identity.')
    elif candidates:
        status, reason = 'Uncertain', ('The retained report only names a controller, ties the RAID timestamp, '
                                       'or was recorded after the member event. A preceding member error is unverified.')
    elif excluded:
        status, reason = 'Uncertain', 'Reports with conflicting or interrupted disk identity were left unassigned.'
    elif aliases:
        status, reason = 'Uncertain', ('A nearby smartd report names a disk alias. No historical mapping to the member '
                                       'was established, so the report was left unassigned.')
    else:
        status, reason = 'Unknown', 'No matching SMART or NVMe failure report was retained near the member event.'
    candidates.sort(key=lambda row: (row['timing'] != 'before', row['match'] != 'stable_identity',
                                     row['match'] == 'controller_label',
                                     abs(row['reference']['monotonic_us'] - event_stamp)))
    return {'status': status, 'reason': reason, 'reports': candidates[:limit],
            'identity_excluded_count': excluded,
            'evidence_truncated': len(candidates) > limit}
