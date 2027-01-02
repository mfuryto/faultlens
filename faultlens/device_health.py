"""Read current health data for one explicitly selected native Linux disk."""

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import stat
import time

from .journal import reject_constant, unique_object

ATA = re.compile(r'sd[a-z]{1,5}\Z')
NVME = re.compile(r'(nvme[0-9]{1,5})n[0-9]{1,5}\Z')
DEVICE_ID = re.compile(r'[1-9][0-9]{0,9}:[0-9]{1,10}\Z')
NATIVE_FILESYSTEMS = {'ext2', 'ext3', 'ext4', 'f2fs', 'xfs'}
ATA_ATTRIBUTES = {5: 'Reallocated_Sector_Ct', 197: 'Current_Pending_Sector', 198: 'Offline_Uncorrectable'}
METRIC_BOUNDS = {
    'ata': {'temperature': (-100, 250), **dict.fromkeys(ATA_ATTRIBUTES.values(), (0, 2**48-1))},
    'nvme': {
        'critical_warning': (0, 255), 'temperature': (-100, 250), 'available_spare': (0, 100),
        'available_spare_threshold': (0, 100), 'percentage_used': (0, 255),
        'media_errors': (0, 2**128-1), 'num_err_log_entries': (0, 2**128-1),
        'unsafe_shutdowns': (0, 2**128-1),
    },
}
ATA_SECTOR_WARNING = 'ATA reports pending or offline uncorrectable sectors.'
NVME_MEDIA_WARNING = 'NVMe reports accumulated media or data-integrity errors.'
NVME_WARNINGS = (
    'Available spare is below its threshold.',
    'A temperature threshold was crossed.',
    'The controller reported degraded reliability.',
    'Media were placed in read-only mode.',
    'The volatile memory backup failed.',
    'A persistent memory region became unreliable or read-only.',
)
LIMIT = ('Current device-reported evidence only. Controller health can cover more than one NVMe namespace. '
         'A passing report cannot establish media integrity, filesystem integrity or the cause of a past incident.')


@dataclass(frozen=True)
class Device:
    name: str
    protocol: str
    number: tuple[int, int]
    sysfs_identity: tuple[int, int]
    power_transition: bool = field(default=False, compare=False)


def validate_selector(value):
    if not isinstance(value, str) or not (ATA.fullmatch(value) or NVME.fullmatch(value) or DEVICE_ID.fullmatch(value)):
        raise ValueError('Use one native disk name or a kernel major:minor device ID.')
    return value


def supports_mount(row):
    number = row.get('device')
    mount_id = row.get('mount_id')
    return (row.get('filesystem_type') in NATIVE_FILESYSTEMS and isinstance(number, str)
            and bool(DEVICE_ID.fullmatch(number)) and type(mount_id) is int and 0 < mount_id < 2**64)


def mount_matches(selector, mount_id):
    from .filesystems import mounts
    from .processes import read_at

    descriptor = os.open('/proc/self', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        rows = mounts(read_at(descriptor, 'mountinfo', 1048576))
    finally:
        os.close(descriptor)
    return any(row['mount_id'] == mount_id and row['device'] == selector and supports_mount(row) for row in rows)


def read_attribute(directory, name):
    with (directory / name).open(encoding='ascii') as handle:
        return handle.read(40).strip()


def resolve_device(selector, *, sys_root=Path('/sys')):
    validate_selector(selector)
    by_number = bool(DEVICE_ID.fullmatch(selector))
    link = sys_root / ('dev/block' if by_number else 'class/block') / selector
    device = link.resolve(strict=True)
    if not device.is_relative_to(sys_root / 'devices') or 'virtual' in device.parts:
        raise ValueError('The selected device is not a native disk.')
    if by_number and read_attribute(device, 'dev') != selector:
        raise ValueError('The mount device identity changed.')
    if (device / 'partition').is_file():
        device = device.parent
    if native := NVME.fullmatch(device.name):
        controller = device.parent
        if (controller.name != native[1] or controller.parent.name != 'nvme'
                or read_attribute(controller, 'transport') != 'pcie'):
            raise ValueError('The selected namespace is not a supported native PCIe NVMe device.')
        protocol = 'nvme'
        power_directory = controller / 'device/power'
    elif (ATA.fullmatch(device.name) and any(re.fullmatch(r'ata[0-9]+', part) for part in device.parts)
          and not any(re.fullmatch(r'usb[0-9]+', part) for part in device.parts)):
        protocol = 'ata'
        power_directory = device / 'device/power'
    else:
        raise ValueError('SMART replay supports direct ATA disks and native PCIe NVMe namespaces.')
    identity = read_attribute(device, 'dev')
    if not DEVICE_ID.fullmatch(identity):
        raise ValueError('The whole disk has no usable kernel device ID.')
    info = device.stat()
    try:
        power = read_attribute(power_directory, 'runtime_status')
    except FileNotFoundError:
        power = 'unknown'
    return Device(device.name, protocol, tuple(map(int, identity.split(':'))), (info.st_dev, info.st_ino),
                  power in {'suspended', 'suspending', 'resuming'})


def pin_device(target):
    return pin_block(target.name, target.number)


def pin_block(name, number):
    descriptor = os.open('/dev/' + name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISBLK(info.st_mode) or info.st_uid != 0
                or (os.major(info.st_rdev), os.minor(info.st_rdev)) != number):
            raise ValueError('The device node did not match the selected disk.')
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def evidence(raw, exit_status, protocol):
    data = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    tool = data.get('smartctl', {})
    status = tool.get('exit_status')
    if type(exit_status) is not int or not 0 <= exit_status <= 255 or type(status) is not int or status != exit_status:
        raise ValueError('Unverified smartctl result')
    messages = [item.get('string', '') for item in tool.get('messages', []) if isinstance(item, dict)]
    if protocol == 'ata' and exit_status == 3 and any(
            re.fullmatch(r'Device is in (?:SLEEP|STANDBY) mode, exit\(3\)\s*', message) for message in messages
            if isinstance(message, str)):
        return 'skipped', 'The disk reported a low-power mode. The health read was skipped.', {}, []
    if protocol == 'ata' and exit_status == 5 and any(
            isinstance(message, str) and message.startswith('CHECK POWER MODE') for message in messages):
        return 'skipped', 'The disk power mode could not be checked. The health read was skipped.', {}, []
    if exit_status & 7:
        if any(isinstance(message, str) and 'permission denied' in message.lower() for message in messages):
            return 'unavailable', 'The disk could not be read with existing permissions.', {}, []
        return 'unavailable', 'The device open, identification or health command did not complete.', {}, []
    device = data.get('device', {})
    if device.get('protocol') != ('NVMe' if protocol == 'nvme' else 'ATA'):
        raise ValueError('The returned device protocol disagreed with the selected disk')

    metrics = {}
    warnings = [label for bit, label in (
        (8, 'The device reported a failing SMART status.'),
        (16, 'A pre-failure attribute reached its threshold.'),
        (32, 'An attribute reached its threshold in the past.'),
        (64, 'The device has retained error log entries.'),
        (128, 'The device has retained self-test error entries.'),
    ) if exit_status & bit]
    passed = data.get('smart_status', {}).get('passed')
    if protocol == 'nvme':
        log = data.get('nvme_smart_health_information_log', {})
        for key, (low, high) in METRIC_BOUNDS[protocol].items():
            value = log.get(key)
            if type(value) is int and low <= value <= high:
                metrics[key] = value
        if warning := metrics.get('critical_warning'):
            warnings.extend(label for bit, label in enumerate(NVME_WARNINGS) if warning & (1 << bit))
            if unknown := warning & ~0x3f:
                warnings.append(f'NVMe reported unknown critical warning bits 0x{unknown:02x}.')
        if metrics.get('media_errors', 0):
            warnings.append(NVME_MEDIA_WARNING)
    else:
        raw_temperature = data.get('temperature', {}).get('current')
        if type(raw_temperature) is int and -100 <= raw_temperature <= 250:
            metrics['temperature'] = raw_temperature
        attributes = data.get('ata_smart_attributes', {}).get('table', [])
        for identity, name in ATA_ATTRIBUTES.items():
            rows = [row for row in attributes if isinstance(row, dict) and row.get('id') == identity and row.get('name') == name]
            if len(rows) == 1:
                value = rows[0].get('raw', {}).get('value')
                if type(value) is int and 0 <= value < 2**48:
                    metrics[name] = value
        if any(metrics.get(key, 0) for key in ('Current_Pending_Sector', 'Offline_Uncorrectable')):
            warnings.append(ATA_SECTOR_WARNING)
    if passed is False and not exit_status & 8:
        warnings.insert(0, 'The device reported a failing SMART status.')
    if warnings:
        return 'warning', 'The device reported health warnings or retained errors.', metrics, warnings
    if passed is True:
        return 'reported_pass', 'The device reported a passing SMART status.', metrics, []
    return 'unknown', 'A complete SMART verdict was not reported.', metrics, []


def unavailable(reason):
    return {'schema_version': 1, 'command': 'device-health', 'state': 'unavailable', 'device': None,
            'protocol': None, 'checked_at_us': time.time_ns() // 1000, 'limit': LIMIT, 'metrics': {}, 'warnings': [],
            'reason': reason}


def collect(selector, runner=None, *, mount_id=None, raid_member=None, disk=None):
    from .commands import CommandRunner

    if disk is not None:
        from .disk_inventory import recheck, validate_binding

        if selector is not None or mount_id is not None or raid_member is not None:
            raise ValueError('Choose one disk health target.')
        validate_binding(disk)
    elif raid_member is None:
        validate_selector(selector)
    else:
        from .raid_member_health import recheck, validate

        if selector is not None or mount_id is not None:
            raise ValueError('Choose one disk health target.')
        validate(raid_member)
    if mount_id is not None and (not DEVICE_ID.fullmatch(selector) or type(mount_id) is not int or not 0 < mount_id < 2**64):
        raise ValueError('A mount ID requires a kernel major:minor device ID.')
    result = unavailable('Device health could not be verified.')
    if disk is not None:
        try:
            target = recheck(disk)
        except (OSError, ValueError, RuntimeError):
            return {**result, 'reason': 'Disk identity is uncertain. Refresh Storage before retrying.'}
    elif raid_member is not None:
        binding = {'array': raid_member['array'], 'member': raid_member['member'], 'state': 'uncertain',
                   'reason': 'The RAID member or disk identity could not be rechecked. Refresh Storage.'}
        result['raid_link'] = binding
        try:
            target = recheck(raid_member)
        except (OSError, ValueError):
            return {**result, 'reason': binding['reason']}
        binding.update(state='verified' if raid_member['wwid'] else 'current_boot',
                       reason=('Current RAID membership and disk WWID matched.'
                               if raid_member['wwid'] else 'Current RAID membership and kernel disk sequence matched. '
                               'A stable hardware identifier is unavailable.'))
    else:
        try:
            if mount_id is not None and not mount_matches(selector, mount_id):
                return {**result, 'reason': 'The selected mount could not be rechecked.'}
            target = resolve_device(selector)
        except FileNotFoundError:
            return {**result, 'reason': 'The selected disk could not be found in the current kernel device inventory.'}
        except (OSError, ValueError):
            return {**result, 'reason': 'The selected device could not be mapped to a supported direct ATA or PCIe NVMe disk.'}
    result.update(device=target.name, protocol=target.protocol)
    if target.power_transition:
        return {**result, 'state': 'skipped', 'reason': 'The kernel reports a suspended device or a power transition.'}
    native = (runner or CommandRunner()).read_device_health(target)
    if disk is not None:
        try:
            if native.state == 'device_changed' or recheck(disk) != target:
                raise ValueError('Disk changed')
        except (OSError, ValueError, RuntimeError):
            return {**result, 'device': None, 'protocol': None,
                    'reason': 'Disk identity could not be verified after the read. Refresh Storage.'}
    elif raid_member is not None:
        try:
            if native.state == 'device_changed' or recheck(raid_member) != target:
                raise ValueError('RAID target changed')
        except (OSError, ValueError):
            reason = 'The RAID member or disk could not be verified after the read. Refresh Storage.'
            binding.update(state='uncertain', reason=reason)
            return {**result, 'device': None, 'protocol': None, 'reason': reason}
    if native.state != 'completed':
        reason = {
            'missing': 'A trusted smartctl executable is unavailable.',
            'permission_denied': 'The disk could not be read with existing permissions.',
            'timeout': 'The device health read exceeded its time limit.',
            'output_limit': 'The device health report exceeded its size limit.',
            'device_changed': 'Device identity changed before the read.',
        }.get(native.state, 'The health read could not be completed.')
        return {**result, 'reason': reason}
    try:
        if disk is None and raid_member is None and (resolve_device(selector) != target
                or mount_id is not None and not mount_matches(selector, mount_id)):
            return {**result, 'reason': 'Device identity changed during the read.'}
        state, reason, metrics, warnings = evidence(native.stdout, native.returncode, target.protocol)
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        return {**result, 'reason': 'The returned health evidence or device identity could not be validated.'}
    # The start of a slow read cannot establish that it completed before an incident.
    return {**result, 'state': state, 'reason': reason, 'metrics': metrics, 'warnings': warnings,
            'checked_at_us': time.time_ns() // 1000}


def detail(report):
    from .investigation import utc

    labels = {'critical_warning': 'NVMe warning mask', 'temperature': 'Temperature (°C)',
              'available_spare': 'Available spare (%)', 'available_spare_threshold': 'Spare threshold (%)',
              'percentage_used': 'Estimated endurance used (%)', 'media_errors': 'Media/data integrity errors',
              'num_err_log_entries': 'Accumulated error log entries', 'unsafe_shutdowns': 'Unsafe shutdowns',
              'Reallocated_Sector_Ct': 'Reallocated sectors (reported raw)',
              'Current_Pending_Sector': 'Pending sectors (reported raw)',
              'Offline_Uncorrectable': 'Offline uncorrectable sectors (reported raw)'}
    view = {'Health result': report['reason']}
    if binding := report.get('raid_link'):
        view['RAID member'] = f"{binding['array']} / {binding['member']}"
        view['Disk association'] = binding['reason']
    if report['device']:
        view['Current disk'] = f"/dev/{report['device']} ({report['protocol'].upper()})"
    if report['warnings']:
        view['Reported warnings'] = report['warnings']
    if report['metrics']:
        view['Measurements'] = [f'{labels[key]} {value}' for key, value in report['metrics'].items()]
    view['Checked at (UTC)'] = utc(report['checked_at_us'])
    view['Evidence limits'] = report['limit']
    return view
