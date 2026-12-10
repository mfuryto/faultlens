"""Private, descriptor-relative local state files."""
import os
from pathlib import Path
import secrets
import stat

DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def private_directory(base, leaf, *, create=False):
    base = Path(base)
    if not base.is_absolute() or '..' in base.parts:
        raise ValueError('Invalid local state directory')
    fd = os.open('/', DIRECTORY_FLAGS)
    try:
        parts = (*base.parts[1:], leaf)
        for index, part in enumerate(parts):
            if index == len(parts) - 1:
                info = os.fstat(fd)
                if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                    raise ValueError('Unsafe local state parent directory')
            try:
                child = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError('Unsafe private local state directory')
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_private(directory, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or info.st_mode & 0o077 or info.st_size > limit):
            raise ValueError('Unsafe private local state file')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError('Private local state file exceeds its size limit')
        return data


def replace_private(directory, name, payload):
    temporary = '.faultlens-' + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(fd, 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(fd)
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass
