import fcntl
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from . import stopping, system
from .policy import Denied, decode, encode, require

LIMIT = 65536
RETIRED = ".retired"
TEMPORARY = re.compile("tmp[a-z0-9_]{8}")
# Files the running command itself wrote or removed, as (record ID, name).
WRITTEN = set()


def require_absent(path, reason, *, dir_fd=None):
    try:
        os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise Denied(reason)


@contextmanager
def locked(folder, *, exclusive=False):
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        fcntl.flock(fd, mode | fcntl.LOCK_NB)
        require(os.path.samestat(os.fstat(fd), folder.lstat()))
        require_absent(RETIRED, "Assessment retired", dir_fd=fd)
        yield fd
    finally:
        os.close(fd)


def trusted(directory):
    info = directory.lstat()
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == 0o700,
        "Unsafe private directory",
    )
    require(not os.path.lexists(directory / ".git"), "Git storage denied")


def store(*, create=False):
    home = Path.home()
    require(home.is_absolute() and home.resolve(strict=True) == home)
    info = home.stat()
    require(
        info.st_uid == os.geteuid() and not info.st_mode & 0o022,
        "A trusted, non-shared home is required",
    )
    for parent in (home, *home.parents):
        require(not os.path.lexists(parent / ".git"), "Git storage denied")
    root = home / ".blackscope"
    if create:
        root.mkdir(mode=0o700, exist_ok=True)
    trusted(root)
    return root


def workspace(key, *, create=False):
    require(re.fullmatch("[0-9a-f]{32}", key), "Invalid record ID")
    folder = store(create=create) / key
    if create:
        stopping.check()
        folder.mkdir(mode=0o700)
    trusted(folder)
    return folder


@contextmanager
def writing(folder, name):
    """Note a write before it happens, so an interruption cannot hide it."""
    mark = folder.name, name
    WRITTEN.add(mark)
    try:
        yield
    except OSError:
        WRITTEN.discard(mark)
        raise


@contextmanager
def regular(path, *, private=False, limit=LIMIT):
    path = Path(path)
    require(path.absolute() == path.resolve(strict=True), "Indirect paths denied")
    require(stat.S_ISREG(path.lstat().st_mode), "Regular files only")
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        if private:
            require(
                info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                "Unsafe private file",
            )
        require(info.st_size <= limit, f"Input exceeds {limit // 1024} KiB")
        yield stream


def load(path, *, private=True, canonical=True):
    with regular(path, private=private) as stream:
        data = stream.read(LIMIT + 1)
        require(len(data) <= LIMIT, "Input exceeds 64 KiB")
        record = decode(data)
        if canonical:
            require(encode(record) == data, "Private record changed")
        return record


def commit(folder, name, data, partial):
    """Replace one file while the caller holds the exclusive folder lock.

    The rename is the commit point. A leftover partial file is never read.
    """
    stopping.check()
    staged = folder / partial
    staged.unlink(missing_ok=True)
    fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        system.flush(stream.fileno())
    stopping.check()
    with writing(folder, name):
        os.rename(staged, folder / name)
    descriptor = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        system.flush(descriptor)
    finally:
        os.close(descriptor)


def save(path, value):
    data = value.encode() if isinstance(value, str) else encode(value)
    require(len(data) <= LIMIT, "Output exceeds 64 KiB")
    stopping.check()
    with (
        locked(path.parent) as fd,
        tempfile.NamedTemporaryFile(dir=path.parent) as stream,
    ):
        stream.write(data)
        stream.flush()
        system.flush(stream.fileno())
        stopping.check()
        with writing(path.parent, path.name):
            os.link(stream.name, path)
        system.flush(fd)
