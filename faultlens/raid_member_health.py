"""Re-read a Linux md member-to-disk binding before using device health."""
import os
from pathlib import Path
import re

from .device_health import DEVICE_ID, resolve_device
from .journal import BOOT_ID
from .processes import DIRECTORY, natural, read_at

NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.!+:-]{0,63}')
WWID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:+ -]{1,127}')
UNAVAILABLE = 'The RAID member could not be linked to a supported native disk with a verifiable identity.'


def read(path, limit=256):
    directory = os.open(path.parent, DIRECTORY)
    try:
        return read_at(directory, path.name, limit).strip()
    finally:
        os.close(directory)


def boot_identity(proc_root):
    try:
        value = read(proc_root / 'sys/kernel/random/boot_id', 64).replace('-', '')
        if BOOT_ID.fullmatch(value) and value != '0' * 32:
            return value
    except (OSError, ValueError):
        pass
    return None


def inode(path):
    stat = path.stat()
    return [stat.st_dev, stat.st_ino]


def disk_identity(disk, sys_root):
    wwid = None
    paths = [disk / 'wwid']
    try:
        parent = (disk / 'device').resolve(strict=True)
        if parent.is_relative_to(sys_root / 'devices'):
            paths.append(parent / 'wwid')
    except (OSError, ValueError):
        pass
    for path in paths:
        try:
            value = read(path)
        except (OSError, ValueError):
            continue
        if WWID.fullmatch(value) and value.lower() not in {'unknown', 'none'}:
            wwid = value
            break
    try:
        sequence = natural(read(disk / 'diskseq')) or None
    except (OSError, ValueError):
        sequence = None
    return wwid, sequence


def identify(array, member, boot, *, sys_root=Path('/sys')):
    if not NAME.fullmatch(array) or not NAME.fullmatch(member) or not boot:
        raise ValueError(UNAVAILABLE)
    array_link = sys_root / 'block' / array
    array_path = array_link.resolve(strict=True)
    member_path = array_path / 'md' / ('dev-' + member)
    if (array_path.name != array or not array_path.is_relative_to(sys_root / 'devices')
            or member_path.resolve(strict=True) != member_path):
        raise ValueError(UNAVAILABLE)
    array_identity, member_identity = inode(array_path), inode(member_path)
    link = member_path / 'block'
    block = link.resolve(strict=True)
    if not block.is_relative_to(sys_root / 'devices'):
        raise ValueError(UNAVAILABLE)
    number = read(block / 'dev')
    if not DEVICE_ID.fullmatch(number) or (sys_root / 'dev/block' / number).resolve(strict=True) != block:
        raise ValueError(UNAVAILABLE)
    target = resolve_device(number, sys_root=sys_root)
    disk = block.parent if (block / 'partition').is_file() else block
    wwid, sequence = disk_identity(disk, sys_root)
    if ((wwid is None and sequence is None) or inode(disk) != list(target.sysfs_identity)
            or inode(array_link) != array_identity or inode(member_path) != member_identity
            or link.resolve(strict=True) != block):
        raise ValueError(UNAVAILABLE)
    proof = {'array': array, 'member': member, 'boot_id': boot, 'array_inode': array_identity,
             'member_inode': member_identity, 'member_device': number, 'disk_inode': list(target.sysfs_identity),
             'disk_device': ':'.join(map(str, target.number)), 'wwid': wwid, 'diskseq': sequence}
    return proof, target


def validate(proof):
    if not isinstance(proof, dict) or set(proof) != {
            'array', 'member', 'boot_id', 'array_inode', 'member_inode', 'member_device',
            'disk_inode', 'disk_device', 'wwid', 'diskseq'}:
        raise ValueError('Invalid RAID disk reference.')
    for key, pattern in (('array', NAME), ('member', NAME), ('boot_id', BOOT_ID),
                         ('member_device', DEVICE_ID), ('disk_device', DEVICE_ID)):
        if not isinstance(proof[key], str) or not pattern.fullmatch(proof[key]):
            raise ValueError('Invalid RAID disk reference.')
    for key in ('array_inode', 'member_inode', 'disk_inode'):
        if (not isinstance(proof[key], list) or len(proof[key]) != 2
                or any(type(value) is not int or not 0 <= value < 2**64 for value in proof[key])):
            raise ValueError('Invalid RAID disk reference.')
    wwid, sequence = proof['wwid'], proof['diskseq']
    if ((wwid is not None and (not isinstance(wwid, str) or not WWID.fullmatch(wwid)))
            or (sequence is not None and (type(sequence) is not int or not 0 < sequence < 2**64))
            or (wwid is None and sequence is None)):
        raise ValueError('Invalid RAID disk reference.')
    return proof


def recheck(proof, *, sys_root=Path('/sys'), proc_root=Path('/proc')):
    boot = boot_identity(proc_root)
    if boot != proof['boot_id']:
        raise ValueError('The RAID member was observed in a different or unknown boot. Refresh Storage.')
    current, target = identify(proof['array'], proof['member'], boot, sys_root=sys_root)
    if current != proof:
        raise ValueError('The RAID member or physical disk changed. Refresh Storage before retrying.')
    return target


def current_binding(array, member, *, sys_root=Path('/sys'), proc_root=Path('/proc')):
    proof, _ = identify(array, member, boot_identity(proc_root), sys_root=sys_root)
    return proof
