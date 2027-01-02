"""Boot-local storage symptoms from the same bounded journal as RAID history."""
import re

from .evidence_links import journal_rows
from .investigation import utc
from .storage_association import BLOCK_ERROR, DEVICE_NAME, EXT4_ERROR

EXT4 = re.compile(rf'^EXT4-fs \(({DEVICE_NAME})\): (.+)')
ABORT = re.compile(rf'^Aborting journal on device ({DEVICE_NAME})-[0-9]+\.')
JOURNAL = re.compile(rf'^JBD2: (?:Error .*|Detected IO errors .*|I/O error .*) (?:on|for) (?:device )?({DEVICE_NAME})-[0-9]+\.?$')
LIMIT = 32
SCOPE = ('Selected journal only. A previous remount or error does not establish the current mount state. '
         'Device names can be reused. Compare boot, disk identity and affected mounts in Storage.')


def retained(child, extra=()):
    """One record per journal cursor, discarding conflicting copies."""
    sources = [rows for _, rows, _ in journal_rows(child, child['journal_records'])]
    seen, conflicts = {}, set()
    for rows in [*sources, extra]:
        for row in rows:
            ref = row['reference']
            key = ref['cursor_sha256'] or (ref['monotonic_us'], ref['realtime_us'], row['metadata']['pid'],
                                           row['metadata']['comm'], row['message'] if row['analysis_text_available'] else None)
            if seen.setdefault(key, row) != row:
                conflicts.add(key)
    return [row for key, row in seen.items() if key not in conflicts and row['analysis_text_available']], bool(conflicts)


def symptom(message):
    if match := EXT4_ERROR.match(message):
        return match[1], 'ext4 corruption signal' if re.search('corrupt|bad checksum|invalid checksum', message, re.I) else 'ext4 error'
    if match := EXT4.match(message):
        text = match[2]
        if text.startswith('Remounting filesystem read-only'):
            return match[1], 'Read-only remount'
        if text.startswith('error count since last fsck:'):
            return match[1], 'Retained ext4 error count'
        if 'aborted journal' in text.lower() or 'journal has aborted' in text.lower():
            return match[1], 'Filesystem journal aborted'
    if match := ABORT.match(message) or JOURNAL.match(message):
        return match[1], 'Filesystem journal failure'
    if match := BLOCK_ERROR.match(message):
        return match[1], 'Block I/O error'
    return None


# Keep host-level faults distinct from evidence naming the affected block device.
MEDIUM = re.compile(rf'^(?:sd [0-9:]+: \[({DEVICE_NAME})\] (?:tag#[0-9]+ )?Sense Key : Medium Error|critical medium error, dev ({DEVICE_NAME}),)')
LINK = re.compile(r'^(ata[0-9]+(?:\.[0-9]+)?): (?:hard resetting link|soft resetting link|SATA link down|exception Emask)')
USB = re.compile(r'^(usb [0-9]+-[0-9.]+): (?:reset .* USB device|USB disconnect)')
DMA = re.compile(r'^(DMAR|AMD-Vi|iommu|IOMMU): .*?(?:fault|IO_PAGE_FAULT|DMA .*error)', re.I)
WINDOW = 120_000_000


def signal(row):
    from .raid_disk_history import NVME_MEDIA, NVME_TIMEOUT

    message = row['message'].removesuffix('\n')
    if match := MEDIUM.match(message):
        return 'Media error', match[1] or match[2]
    if match := NVME_MEDIA.fullmatch(message):
        return 'Media error', match[1]
    if match := NVME_TIMEOUT.fullmatch(message):
        return 'Controller timeout', match[1]
    if match := LINK.match(message) or USB.match(message):
        return 'Storage link reset or interruption', match[1]
    if match := DMA.match(message):
        return 'DMA or IOMMU fault', match[1]
    if match := BLOCK_ERROR.match(message):
        return 'Block I/O error', match[1]
    return None


def assess(event, signals, versions, identities):
    ref, device = event['reference'], event['device']
    alternatives = {}
    for (kind, name), row in signals:
        source = row['reference']
        delta = ref['monotonic_us'] - source['monotonic_us']
        if not 0 < delta <= WINDOW or source['realtime_us'] > ref['realtime_us']:
            continue
        block_id = row['metadata'].get('kernel_device')
        if kind in {'Media error', 'Block I/O error'}:
            if name != device or (event['block_id'] and block_id and event['block_id'] != block_id):
                continue
            match, _ = identities.compare(device, event, name, row)
            if match in {'different', 'uncertain'}:
                continue
            link = ('Matching historical disk identity.' if match == 'same' else
                    'Same device name. Stable disk identity unverified.')
        elif kind == 'Controller timeout':
            if not re.fullmatch(name + r'n[0-9]+(?:p[0-9]+)?', device):
                continue
            link = 'Controller numbering only. The path is unverified and multiple namespaces may share it.'
        else:
            link = 'Timing only. Device path unverified.'
        if kind not in alternatives or delta < alternatives[kind]['before_us']:
            alternatives[kind] = {'signal': kind, 'component': name, 'before_us': delta,
                                  'link': link, 'reference': source}
    releases = [v for v in versions if v['change'] == 'Booted kernel release' and v['boot_id'] == ref['boot_id']]
    context = None
    if len(releases) == 1:
        row = releases[0]
        source = row['source']['reference']
        if source['monotonic_us'] < ref['monotonic_us'] and source['realtime_us'] <= ref['realtime_us']:
            context = {'active': row['runtime_version'], 'previous': row['previous_runtime_version'], 'reference': source}
    if 'Media error' in alternatives:
        check = 'Match WWN and SMART/NVMe history before attributing this to a physical disk.'
    elif 'Controller timeout' in alternatives or 'Storage link reset or interruption' in alternatives:
        check = 'Check which devices share the affected link or controller and compare their error times.'
    elif 'DMA or IOMMU fault' in alternatives:
        check = 'Match the PCI device to the storage controller and compare driver and kernel reports across boots.'
    elif 'Block I/O error' in alternatives:
        check = 'Trace the earlier I/O error through the block layers and check the underlying disk.'
    else:
        check = 'Check earlier I/O and controller reports for this device. Confirm the backup and disk identity.'
    return {'cause': 'Unknown', 'preceding': list(alternatives.values()), 'kernel': context, 'first_check': check}


def explanation(assessment):
    lines = []
    for item in assessment['preceding']:
        lines.append(f"{item['signal']} on {item['component']} {item['before_us']/1e6:g}s earlier. {item['link']}")
    if not lines:
        lines.append('No matching earlier signal in the retained two minutes. Media and controller faults remain possible.')
    if kernel := assessment['kernel']:
        previous = ' | earlier boot ' + kernel['previous'] if kernel['previous'] else ''
        lines.append('Booted kernel ' + kernel['active'] + previous + '. Kernel or driver involvement is unverified.')
    return [*lines, assessment['first_check']]


def build(data, captured):
    result = []
    gaps = []
    signals = {}
    versions = data['system_changes']['rows']
    for child in data['investigations']:
        boot = child['selected_boot']['boot_id']
        records, conflict = retained(child, captured[boot][0])
        if conflict:
            gaps.append('Conflicting or unreadable journal entries were excluded.')
        signals[boot] = []
        for row in records:
            if row['metadata']['transport'] != 'kernel':
                continue
            if item := signal(row):
                signals[boot].append((item, row))
            if event := symptom(row['message']):
                result.append({'device': event[0], 'event': event[1], 'reference': row['reference'],
                               'block_id': row['metadata'].get('kernel_device')})
    result.sort(key=lambda item: item['reference']['realtime_us'], reverse=True)
    if len(result) > LIMIT:
        gaps.append('Only the latest 32 incidents by receipt time are shown.')
    for event in result[:LIMIT]:
        if event['event'] != 'Retained ext4 error count':
            boot = event['reference']['boot_id']
            event['assessment'] = assess(event, signals[boot], versions, captured[boot][1])
    for row in data['raid_history']['events']:
        if row['event'] == 'member_disabled':
            ref = row['raid_report']['reference']
            event = {'reference': ref, 'device': row['member'], 'block_id': None}
            boot = ref['boot_id']
            row['storage_assessment'] = assess(event, signals[boot], versions, captured[boot][1])
    if data['raid_history']['gaps']:
        gaps.append('Check RAID history data coverage for gaps in the selected journal.')
    return {'events': result[:LIMIT], 'scope': SCOPE, 'gaps': list(dict.fromkeys(gaps))}


def detail(report):
    lines = []
    first = next((event for event in report['events'] if 'assessment' in event), None)
    detail = {}
    if first:
        detail['First check'] = first['device'] + ' | ' + first['assessment']['first_check']
        detail['Possible explanations'] = explanation(first['assessment'])[:-1]
    for event in report['events']:
        ref = event['reference']
        lines.append(f"{utc(ref['realtime_us'])} | boot {ref['boot_id'][:8]} | {event['device']} | {event['event']}")
        if event is not first and event.get('assessment', {}).get('preceding'):
            lines.extend('  ' + text for text in explanation(event['assessment'])[:-1])
    return {**detail, 'Recorded events': lines, 'Scope': report['scope'],
            'Coverage': report['gaps'] or ['Journal retention is unknown.']}
