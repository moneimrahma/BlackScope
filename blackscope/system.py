"""What the systems that BlackScope runs on do in different ways."""

import errno
import fcntl
import functools
import os
import resource
import sys

MAC = sys.platform == "darwin"
UNSUPPORTED = (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOTTY)
SUPPORTED = (("linux", "x86_64"), ("linux", "aarch64"), ("darwin", "arm64"))
# Before 3.13, Python cannot wait for a program on macOS without collecting it.
PYTHON = (3, 13) if MAC else (3, 12)
# Lists the numbers of the files that this process has open.
OPEN = "/dev/fd" if MAC else "/proc/self/fd"
# The certificates that macOS brings along.
ROOTS = "/etc/ssl/cert.pem"
USAGE, NUMBERS, FOOTPRINT, IN_GROUP = 2, 64, 9, 2


def name():
    return sys.platform, os.uname().machine


def complete():
    """Whether rehearse and collect work here. All other commands need less."""
    return name() == SUPPORTED[0]


def processors():
    if MAC:
        return os.cpu_count() or 1
    return len(os.sched_getaffinity(0))


@functools.cache
def _library():
    import ctypes

    return ctypes, ctypes.CDLL("/usr/lib/libproc.dylib")


def _footprint(number):
    ctypes, library = _library()
    usage = (ctypes.c_uint64 * NUMBERS)()
    failed = library.proc_pid_rusage(number, USAGE, ctypes.byref(usage))
    return 0 if failed else usage[FOOTPRINT]


def group_memory(group):
    """The private memory of all processes of a group on macOS, or 0 if it is not known.
    Linux limits them itself."""
    if not MAC:
        return 0
    try:
        ctypes, library = _library()
        numbers = (ctypes.c_int * 1024)()
        size = library.proc_listpids(IN_GROUP, group, numbers, ctypes.sizeof(numbers))
        found = numbers[: max(0, size) // ctypes.sizeof(ctypes.c_int)]
        return sum(_footprint(number) for number in found if number)
    except Exception:
        return 0


def spelled(path):
    """The path with the names as the disk has them. macOS also finds a folder by a name
    in other letters, and then one project would have two names."""
    if not MAC:
        return path
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NONBLOCK)
    try:
        name = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))
    finally:
        os.close(fd)
    return type(path)(os.fsdecode(name.partition(b"\0")[0]))


def memory():
    """The private memory of this process in bytes, or 0 if it is not known."""
    try:
        if MAC:
            return _footprint(os.getpid())
        with open("/proc/self/statm", "rb") as stream:
            return int(stream.read().split()[5]) * resource.getpagesize()
    except Exception:
        return 0


def flush(fd):
    """Return once the disk has what was written. On macOS, fsync alone leaves it in the
    memory of the disk, where it is lost if the power fails."""
    os.fsync(fd)
    if MAC:
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
        except OSError as error:
            # Not every disk can do it. Any other answer means that it was not saved.
            if error.errno not in UNSUPPORTED:
                raise
