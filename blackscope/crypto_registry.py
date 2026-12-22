"""Which module reads which file. The first one that wants a file gets it."""

import contextlib
import gc
import resource
import signal
import threading
import time

from . import (
    crypto_go,
    crypto_java,
    crypto_javascript,
    crypto_python,
    crypto_settings,
    stopping,
)
from .crypto_analysis import COMPLEX, FAILED, MAX_SOURCE, NESTED, Analysis

ANALYZERS = (
    crypto_python,
    crypto_javascript,
    crypto_go,
    crypto_java,
    crypto_settings,
)


# What reading one file may take. Dense ordinary files of 1 MiB stay far below both.
SECONDS = 20
MEMORY = 1024**3
EVERY = 0.25


class TooMuch(BaseException):
    """One file took too much. No reader can take this for an error of its own."""


def choose(path, head):
    for analyzer in ANALYZERS:
        try:
            if analyzer.wants(path, head):
                return analyzer
        except Exception:
            # Then it is not known whose file this is. analyze says what went wrong.
            return analyzer
    return None


def largest(path, analyzer):
    """How many bytes of a file are read at most."""
    return MAX_SOURCE


def raw(path, analyzer):
    """Whether a file is read even if it is binary, minified or made by a program."""
    return analyzer is crypto_settings


def _memory():
    """The private memory of this process in bytes, or 0 if it is not known."""
    try:
        with open("/proc/self/statm", "rb") as stream:
            return int(stream.read().split()[5]) * resource.getpagesize()
    except Exception:
        return 0


def _bounded(work, used, seconds=None):
    """Do the work, but raise TooMuch in it once it took more than one file may.

    The time is CPU time, so a pause of the computer does not count. The signal comes
    again and again, because Python can lose an exception. It arrives between two steps
    of Python, so a single long step ends first.
    """
    previous = signal.getsignal(signal.SIGPROF)
    main = threading.current_thread() is threading.main_thread()
    if not main or previous is None:
        # Only the main thread gets signals, and None could not be put back.
        return work()
    seconds = seconds or SECONDS
    running, timer, start = True, (0, 0), time.process_time()

    def look(*_):
        if running and (
            time.process_time() - start > seconds or used and _memory() > used + MEMORY
        ):
            raise TooMuch

    try:
        try:
            signal.signal(signal.SIGPROF, look)
            timer = signal.setitimer(signal.ITIMER_PROF, EVERY, EVERY)
            return work()
        finally:
            running = False
            # A stop signal may keep the rest from running, and a timer that is still on
            # when Python ends would end it with a signal of its own.
            signal.setitimer(signal.ITIMER_PROF, 0)
    finally:
        # Again, in case the signal came just before. The next one is far away.
        running = False
        with stopping.held():
            signal.setitimer(signal.ITIMER_PROF, 0)
            signal.signal(signal.SIGPROF, previous)
            signal.setitimer(signal.ITIMER_PROF, *timer)


def guarded(work, seconds=None):
    """Return (result, problem). Whatever goes wrong in the work ends here."""
    used = _memory()
    collecting = gc.isenabled()
    gc.disable()  # It takes half of the time, and one file makes little to collect.
    try:
        return _bounded(work, used, seconds), None
    except RecursionError:
        problem = NESTED
    except (MemoryError, TooMuch):
        problem = COMPLEX
    except Exception:
        problem = FAILED
    finally:
        if collecting:
            gc.enable()
        if used and _memory() > used + MEMORY // 4:
            gc.collect()  # Or what such files leave behind would add up.
    return None, problem


@contextlib.contextmanager
def keeping(every=100):
    """For a loop that keeps what it makes of each file. Python would look at all of it
    again and again for garbage. Call what this gives once for each file."""
    collecting, count = gc.isenabled(), 0

    def kept():
        nonlocal count
        count += 1
        if count % every == 0:
            gc.collect()
            gc.freeze()

    gc.disable()
    try:
        yield kept
    finally:
        gc.unfreeze()
        if collecting:
            gc.enable()


def analyze(analyzer, path, content):
    """Run one analyzer. Whatever goes wrong in it ends here, not the scan."""
    result, problem = guarded(lambda: analyzer.analyze(path, content))
    return Analysis(analyzer.LANGUAGE, problem=problem) if problem else result
