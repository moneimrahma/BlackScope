"""What the tests need to know about the system they run on."""

import contextlib
import os
import subprocess
import sys
import unittest

from blackscope import system

COMPLETE = system.complete()
ONLY = "rehearse and collect work only on Linux with x86-64"
complete = unittest.skipUnless(COMPLETE, ONLY)
linux = unittest.skipUnless(
    sys.platform == "linux", "the connection to a local model works only on Linux"
)


@contextlib.contextmanager
def full():
    """A place that takes no output: a full disk, or a pipe that nobody reads."""
    if os.path.exists("/dev/full"):
        with open("/dev/full", "w") as stream:
            yield stream
        return
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "w") as stream:
        yield stream


def gone(number):
    """True if the process ended. One that waits to be collected (Z), or is just being
    collected (X), has ended too. ps asks the kernel in its own way on each system."""
    done = subprocess.run(
        ["ps", "-o", "stat=", "-p", str(number)], capture_output=True, text=True
    )
    assert not done.stderr, done.stderr
    return done.stdout.strip()[:1] in ("", "Z", "X")
