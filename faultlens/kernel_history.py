"""Bounded boot-local evidence about kernel, driver and firmware versions."""
from collections import defaultdict
import re

from .evidence_links import Evidence, journal_rows
from .journal import entries, evidence_record

MAX_RECORDS = 96
BOOT_HEADER_US = 60_000_000
VERSION = r'[0-9][A-Za-z0-9.+_~-]{0,95}'
PCI = r'[a-f0-9]{4}:[a-f0-9]{2}:[a-f0-9]{2}\.[0-7]'
BOOT = re.compile(rf'^Linux version ({VERSION})(?: |$)')
IWL = re.compile(rf'^iwlwifi ({PCI}): loaded firmware version ({VERSION})(?: |$)')
IWL_FAULT = re.compile(rf'^iwlwifi ({PCI}): Microcode SW error detected(?:\.| |$)')
NVIDIA = re.compile(rf'^NVRM: loading NVIDIA UNIX (?:[A-Za-z0-9_]+ Kernel Module|Open Kernel Module for [A-Za-z0-9_]+) +({VERSION})(?: |$)')
XID = re.compile(r'^NVRM: Xid \((?:PCI:)?([a-f0-9]{4}:[a-f0-9]{2}:[a-f0-9]{2}(?:\.[0-7])?)\): (\d{1,4})(?:,| |$)')
USB = re.compile(r'^usbcore: (registered new|deregistering) (?:interface|device) driver ([A-Za-z0-9_.-]{1,64})$')
MICROCODE = re.compile(r'^microcode: (?:Current revision: |updated early to revision )(0x[0-9a-fA-F]{1,8})(?:,| |$)')
PANIC = re.compile(r'^Kernel panic - not syncing:')
KERNEL_HISTORY_GREP = r'^(Linux version |Kernel panic - not syncing:|iwlwifi .*: (loaded firmware version |Microcode SW error detected)|NVRM: (loading NVIDIA UNIX |Xid \()|usbcore: (registered new|deregistering) (interface|device) driver |microcode: (Current revision: |updated early to revision ))'

FIRMWARE_PACKAGES = {'linux-firmware', 'firmware-linux', 'firmware-linux-free', 'firmware-linux-nonfree',
                     'firmware-iwlwifi', 'firmware-amd-graphics', 'firmware-realtek', 'firmware-misc-nonfree',
                     'intel-microcode', 'amd64-microcode'}
IMAGE = re.compile(rf'linux-image-(?:unsigned-)?({VERSION})')


def package_metadata(row):
    if row['category'] != 'Package action':
        return None
    name = row['component'].partition(':')[0]
    if match := IMAGE.fullmatch(name):
        return 'Kernel image', match[1]
    if name.startswith(('linux-image-', 'linux-headers-')):
        return 'Kernel package', None
    if name.startswith(('linux-modules-', 'nvidia-driver-', 'nvidia-dkms-')) or name.endswith('-dkms'):
        return 'Driver package', None
    if name in FIRMWARE_PACKAGES:
        return 'Firmware package', None
    return None


def observed(records):
    for item in records:
        record = item.record
        message = record.get('message')
        if record['metadata']['transport'] != 'kernel' or not isinstance(message, str):
            continue
        if (match := BOOT.match(message)) and item.scope[1] <= BOOT_HEADER_US:
            yield 'kernel', 'Linux', match[1], item
        elif match := IWL.match(message):
            yield 'firmware', 'iwlwifi '+match[1], match[2], item
        elif match := IWL_FAULT.match(message):
            yield 'fault', 'iwlwifi '+match[1], None, item
        elif match := NVIDIA.match(message):
            yield 'driver', 'NVIDIA', match[1], item
        elif XID.match(message):
            yield 'fault', 'NVIDIA', None, item
        elif match := USB.fullmatch(message):
            kind = 'registered' if match[1] == 'registered new' else 'deregistered'
            yield kind, match[2], None, item
        elif match := MICROCODE.match(message):
            yield 'microcode', 'CPU microcode', match[1].lower(), item
        elif PANIC.match(message):
            yield 'fault', 'Linux', None, item


def history_records(child, runner, until, system):
    identity = child['selected_boot']['boot_id']
    query = getattr(runner, 'read_kernel_history', None)
    retained = []
    coverage = 'Targeted history unavailable · using retained journal'
    incomplete = False
    if query and until is not None:
        result = query(identity, until, system=system)
        if result.state == 'completed' and result.returncode == 0:
            try:
                parsed, _, _ = entries(result.stdout, identity, validator=lambda item:
                    item.transport == 'kernel' and item.realtime_us <= until and
                    item.message is not None and re.match(KERNEL_HISTORY_GREP, item.message) is not None)
                if len(parsed) > MAX_RECORDS+1:
                    raise ValueError('Over kernel history record limit')
                incomplete = len(parsed) > MAX_RECORDS
                retained = [evidence_record(item) for item in parsed[-MAX_RECORDS:]]
                coverage = ('Partial · record limit reached' if incomplete else
                            'Read' if retained else 'No targeted kernel reports retained')
            except ValueError:
                coverage = 'Invalid targeted history · using retained journal'
    records = []
    seen = set()
    sources = [(name, items) for name, items, _ in journal_rows(child, child.get('journal_records', []))]
    for source, items in [*sources, ('kernel_history', retained)]:
        for index, record in enumerate(items):
            cursor = record['reference'].get('cursor_sha256')
            if cursor and cursor in seen:
                continue
            if cursor:
                seen.add(cursor)
            records.append(Evidence(source, index, record))
    return list(observed(records)), retained, coverage, incomplete


def active_row(kind, component, version, record, previous):
    title = {'kernel': 'Booted kernel release', 'driver': 'Kernel module version reported',
             'firmware': 'Firmware image load reported', 'microcode': 'CPU microcode revision reported',
             'registered': 'USB driver registered', 'deregistered': 'USB driver deregistered'}[kind]
    return {'category': 'Kernel runtime', 'component': component, 'change': title,
            'runtime_version': version, 'previous_runtime_version': previous,
            'completion': version or 'Version unreported', 'assessment': 'Uncertain',
            'reason': 'The kernel reported this runtime observation. No matching failure was established.',
            'missing': 'Evidence that this version or change contributed to the incident.',
            'realtime_us': record.reference['realtime_us'], 'boot_id': record.scope[0],
            'source': record.link(), 'failure': None}


def build(report, packages, runner, since, until):
    rows, coverage, originals = [], {}, {}
    kernels = []
    bound_system = report['journal_scope']['requested'] == 'system'

    def in_window(record):
        stamp = record.reference['realtime_us']
        return (since is None or stamp >= since) and (until is None or stamp <= until)

    for child in report['investigations']:
        boot = child['selected_boot']['boot_id']
        # Use the incident upper bound when available. Boot context may predate the selected start.
        evidence, originals[boot], coverage[boot], incomplete = history_records(child, runner, until, bound_system)
        if not any(kind == 'kernel' for kind, _, _, _ in evidence):
            coverage[boot] += ' · booted kernel release unknown'
        groups = defaultdict(list)
        for kind, component, version, record in evidence:
            family = (('kernel' if component == 'Linux' else 'driver' if component == 'NVIDIA' else 'firmware')
                      if kind == 'fault' else 'usb' if kind in {'registered', 'deregistered'} else kind)
            groups[family, component].append((kind, component, version, record))
        for (family, component), events in groups.items():
            versions = sorted((event for event in events if event[0] != 'fault'), key=lambda event: event[3].scope[1])
            faults = sorted((event for event in events if event[0] == 'fault' and in_window(event[3])),
                            key=lambda event: event[3].scope[1])
            candidates = []
            for index, (kind, _, version, record) in enumerate(versions):
                previous = versions[index-1] if index else None
                before = previous[2] if (previous and not incomplete and previous[3].scope[1] < record.scope[1]
                                         and previous[2] != version) else None
                row = active_row(kind, component, version, record, before)
                if before is not None:
                    row['journal_references'] = [previous[3].link()]
                if kind == 'kernel':
                    if len(versions) == 1:
                        kernels.append((record, version, row, incomplete))
                    else:
                        row['completion'] = 'Conflicting kernel banners'
                        row['reason'] = 'Multiple boot banners were retained. The active release is ambiguous.'
                candidates.append((row, record))
            for _, _, _, failure in faults[:1]:
                prior = [(row, record) for row, record in candidates if record.scope[1] < failure.scope[1]]
                if prior:
                    row, record = prior[-1]
                    tied = len(prior) > 1 and prior[-2][1].scope[1] == record.scope[1]
                    conflicting_boot_headers = family == 'kernel' and len(versions) != 1
                    changed_at_fault = any(item.scope[1] == failure.scope[1] for _, item in candidates)
                    row['failure'] = failure.link()
                    if incomplete or tied or conflicting_boot_headers or changed_at_fault:
                        row['reason'] = 'The retained versions or their order are ambiguous around this failure.'
                    else:
                        row['assessment'] = 'Supported sequence'
                        row['reason'] = ('A preceding runtime report and a component-specific failure share the same boot. '
                                         'The journal association does not establish the version as the cause.')
                    if match := XID.match(failure.record['message']):
                        row['device'] = match[1]
                else:
                    rows.append({'category': 'Kernel runtime', 'component': component, 'change': 'Component fault reported',
                                 'runtime_version': None, 'completion': 'Active version unknown', 'assessment': 'Uncertain',
                                 'reason': 'No preceding runtime version report was retained for this component in this boot.',
                                 'missing': 'A preceding kernel, driver or firmware version report in the same boot.',
                                 'realtime_us': failure.reference['realtime_us'], 'boot_id': boot,
                                 'source': failure.link(), 'failure': None})
            # Include boot context and the latest component report even if they predate the window.
            latest = versions[-1][3] if versions else None
            rows.extend(row for row, record in candidates if row['failure'] or in_window(record) or
                        family == 'kernel' or record is latest)
    kernels.sort(key=lambda entry: entry[0].reference['realtime_us'])
    for (old, old_release, _, old_limited), (new, new_release, row, new_limited) in zip(kernels, kernels[1:]):
        if (old_release != new_release and not (old_limited or new_limited)
                and old.reference['realtime_us'] < new.reference['realtime_us']):
            row['previous_runtime_version'] = old_release
            row['previous_boot_reference'] = old.link()
    for row in packages:
        metadata = package_metadata(row)
        if metadata is None:
            continue
        row['package_kind'], release = metadata
        if release is None or row.get('completion') not in {'Installed according to dpkg', 'Completed according to APT'}:
            continue
        matches = [item for item in kernels
                   if item[1] == release and row.get('completion_realtime_us', row['realtime_us']) <
                   item[0].reference['realtime_us'] and not item[3]]
        if len(matches) == 1:
            boot_record, version, active, _ = matches[0]
            row['matching_boot_release'] = version
            row['journal_references'] = [boot_record.link()]
            row['reason'] += ' A later retained boot banner reports the exact kernel release named by this package.'
            if active.get('failure') and active['assessment'] == 'Supported sequence':
                row['assessment'] = 'Supported sequence'
                row['failure'] = active['failure']
    return rows, originals, coverage
