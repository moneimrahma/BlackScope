"""Remember a stop signal, even when Python loses the exception that carries it.

Python ignores an exception raised inside a weakref callback or __del__. So the
signal is written down first, and every save, request and step calls check().
"""

import signal
import sys
import threading
import weakref
from contextlib import contextmanager


class _Mark:
    """Lives exactly as long as the exception that holds it."""


class Stop:
    def __init__(self):
        self.received = []
        self.raised = lambda: None
        self.held = 0
        self.closed = True
        self.finished = self.delivered = False

    def open(self):
        """Raise from here on. The caller is ready to catch it."""
        self.closed = False
        check()

    def interrupt(self):
        """This must be KeyboardInterrupt itself. subprocess waits without a limit
        for any other type, even a subclass, if the signal came while it polled."""
        error = KeyboardInterrupt()
        error.mark = _Mark()
        self.raised = weakref.ref(error.mark)
        return error

    def handle(self, number, _):
        self.received.append(number)
        # While an earlier exception is still on its way, cleanup is running.
        if not self.closed and not self.held and self.raised() is None:
            raise self.interrupt()


_current = Stop()


def check():
    """Stop here if a signal came, whatever became of its exception."""
    if _current.received and not _current.held:
        raise _current.interrupt()


def forget():
    """For a copy of this process that is ended from outside, never by itself."""
    global _current
    _current = Stop()


@contextmanager
def held():
    """Finish a short cleanup or the end of a save. Signals are only remembered."""
    _current.held += 1
    try:
        yield
    finally:
        _current.held -= 1


@contextmanager
def showing():
    """Deliver a result. The work before it is done, so say that if stopped now."""
    _current.finished = True
    check()
    yield
    _current.delivered = True


@contextmanager
def stoppable():
    """Turn stop signals into cleanup for one command."""
    global _current
    outer, stop = _current, Stop()
    _current = stop
    previous, hook = {}, sys.unraisablehook

    def ignored(lost):
        if lost.exc_type is not KeyboardInterrupt or not stop.received:
            hook(lost)

    try:
        if threading.current_thread() is threading.main_thread():
            sys.unraisablehook = ignored
            for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                if signal.getsignal(number) is not signal.SIG_IGN:
                    previous[number] = signal.signal(number, stop.handle)
        yield stop
    finally:
        stop.closed = True
        sys.unraisablehook = hook
        _current = outer
        # SIGINT goes last. Python's own handler for it raises.
        for number, handler in reversed(previous.items()):
            signal.signal(number, handler)
