"""Run one installed program with fixed arguments, and end its process group in every
case, also if BlackScope itself is killed. What leaves the group keeps running.

There is no shell. The program gets a new session without a terminal, so it cannot ask
for anything, and a small environment. It is trusted like any program the user installed.
What it prints is untrusted.
"""

import fcntl
import os
import resource
import selectors
import shutil
import signal
import subprocess
import time
from contextlib import contextmanager

from . import stopping, system

TICK = 0.1
ERRORS = 1024 * 1024
MEMORY = 4 * 1024**3
# Names the program may need to find its settings, folders and proxy. Values are passed
# on and never looked at.
ENVIRONMENT = ("HOME", "PATH", "USER", "LOGNAME", "TMPDIR")


class Failed(Exception):
    """kind is "time", "output", "space" or "missing"."""

    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


def find(name):
    """Return the absolute path of a program on PATH, or None."""
    path = shutil.which(name)
    return path if path and os.path.isabs(path) else None


def environment(names=(), **fixed):
    kept = {n: os.environ[n] for n in (*ENVIRONMENT, *names) if n in os.environ}
    return kept | {"LC_ALL": "C"} | fixed


def _pipe():
    """A pipe apart from numbers 0 to 2, which become the program's own files."""
    ends = os.pipe()
    try:
        return [fcntl.fcntl(end, fcntl.F_DUPFD_CLOEXEC, 3) for end in ends]
    finally:
        for end in ends:
            os.close(end)


def _watch(lifeline):
    """Kill this group once BlackScope is gone, whatever ended it.

    Only BlackScope holds the other end of the pipe, so the kernel closes that end even
    after kill -9. If it is gone already, reading ends at once. A signal for the death of
    the parent would follow a thread and would not reach what the program starts itself.
    """
    signal.pthread_sigmask(signal.SIG_BLOCK, signal.valid_signals())
    for name in os.listdir(system.OPEN):
        if int(name) != lifeline:
            try:
                os.close(int(name))
            except OSError:
                continue
    while os.read(lifeline, 1):
        continue
    os.kill(0, signal.SIGKILL)


def _guard(lifeline):
    """Leave a watcher in the program's group. It is not a child of the program."""
    helper = os.fork()
    if helper:
        if os.waitpid(helper, 0)[1]:
            raise OSError
        return
    code = 1
    try:
        if os.fork():
            code = 0
        else:
            _watch(lifeline)
    finally:
        os._exit(code)


def _limits(file_size, memory):
    limits = [(resource.RLIMIT_FSIZE, file_size)]
    if not system.MAC:  # It refuses limits for memory, so chunks() looks instead.
        limits.append((resource.RLIMIT_DATA, memory))

    def apply():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        for kind, value in limits:
            _, most = resource.getrlimit(kind)
            if most != resource.RLIM_INFINITY:
                value = min(value, most)
            resource.setrlimit(kind, (value, value))

    return apply


def _prepare(lifeline, file_size, memory):
    limit = _limits(file_size, memory)

    def apply():
        _guard(lifeline)
        limit()

    return apply


def _end(child):
    """Kill the whole group before the leader is reaped, so its number is still ours."""
    with stopping.held():
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()


@contextmanager
def started(command, *, env, cwd, file_size, memory=MEMORY, stdin=None):
    """Start the program and yield it. On the way out its whole group is ended."""
    child, pipe = None, []
    try:
        with stopping.held():
            pipe += _pipe()
            # A signal between the start and the assignment would lose the process.
            try:
                child = subprocess.Popen(  # noqa: S603
                    command,
                    env=env,
                    cwd=cwd,
                    stdin=subprocess.DEVNULL if stdin is None else stdin,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                    preexec_fn=_prepare(pipe[0], file_size, memory),
                )
            except (OSError, subprocess.SubprocessError):
                raise Failed("missing") from None
            os.close(pipe.pop(0))
        stopping.check()
        yield child
    finally:
        if child is not None:
            _end(child)
            child.stdout.close()
            child.stderr.close()
        for number in pipe:
            os.close(number)


def _exited(child):
    """True once the program ended. It stays unreaped, so its group number is kept."""
    return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)


def chunks(child, seconds, *, watch=lambda: None, errors=None):
    """Yield what the program prints until it ends. errors collects its messages."""
    deadline = time.monotonic() + seconds
    errors = bytearray() if errors is None else errors
    with selectors.DefaultSelector() as ready:
        for stream in (child.stdout, child.stderr):
            os.set_blocking(stream.fileno(), False)
            ready.register(stream, selectors.EVENT_READ)
        while ready.get_map():
            stopping.check()
            if time.monotonic() > deadline:
                raise Failed("time")
            if system.group_memory(child.pid) > MEMORY:
                raise Failed("space")
            watch()
            # Read before asking, so nothing printed just before the end is missed.
            ended = _exited(child)
            events = ready.select(0 if ended else TICK)
            if ended and not events:
                return
            for key, _ in events:
                data = os.read(key.fd, 1024 * 1024)
                if not data:
                    ready.unregister(key.fileobj)
                elif key.fileobj is child.stderr:
                    errors.extend(data[: ERRORS - len(errors)])
                else:
                    yield data
        while not _exited(child):
            stopping.check()
            if time.monotonic() > deadline:
                raise Failed("time")
            if system.group_memory(child.pid) > MEMORY:
                raise Failed("space")
            watch()
            time.sleep(TICK / 4)


def run(command, *, seconds, output, watch=lambda: None, **options):
    """Return (exit code, stdout, first part of stderr). Raise Failed at a limit."""
    result, errors = bytearray(), bytearray()
    with started(command, **options) as child:
        for data in chunks(child, seconds, watch=watch, errors=errors):
            result += data
            if len(result) > output:
                raise Failed("output")
    return child.returncode, bytes(result), bytes(errors)
