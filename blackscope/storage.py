import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .policy import decode, encode, require

LIMIT = 65536


def trusted(directory):
    info = directory.lstat()
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == 0o700,
        "Unsafe private directory",
    )
    require(not os.path.lexists(directory / ".git"), "Git storage denied")


def workspace(key, *, create=False):
    require(re.fullmatch("[0-9a-f]{32}", key), "Invalid assessment ID")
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
    folder = root / key
    if create:
        folder.mkdir(mode=0o700)
    trusted(folder)
    return folder


@contextmanager
def regular(path, *, private=False):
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
        require(info.st_size <= LIMIT, "Input exceeds 64 KiB")
        yield stream


def load(path, *, private=True, canonical=True):
    with regular(path, private=private) as stream:
        data = stream.read(LIMIT + 1)
        require(len(data) <= LIMIT, "Input exceeds 64 KiB")
        record = decode(data)
        if canonical:
            require(encode(record) == data, "Private record changed")
        return record


def save(path, value):
    data = value.encode() if isinstance(value, str) else encode(value)
    require(len(data) <= LIMIT, "Output exceeds 64 KiB")
    with tempfile.NamedTemporaryFile(dir=path.parent) as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
        os.link(stream.name, path)
