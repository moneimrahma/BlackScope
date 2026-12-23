"""Run one real command and SIGKILL this process just before write number N.

With "lose:N" it gets SIGINT there instead, inside a callback whose exceptions
Python ignores. What happened is written to ~/lost.json.
"""

import json
import os
import signal
import sys
import tempfile
import weakref
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from blackscope import cli, policy, system, workflow

WRITES = {"os.mkdir", "os.link", "os.remove", "os.rename", "os.rmdir"}
FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT
CONTROLS = {
    "https": True,
    "tls_modern": True,
    "certificate_valid": True,
    "hsts": False,
    "csp": False,
    "frame_protection": False,
    "referrer_policy": False,
}


def lose(number=signal.SIGINT, *, finalizer=False):
    """Deliver a signal where Python ignores its exception. Say what its handler did."""
    outcome = []
    handler = signal.getsignal(number)

    def witness(*args):
        outcome.append("kept")
        handler(*args)

    def deliver(_):
        try:
            os.kill(os.getpid(), number)
            for _ in range(1000):
                pass
        except KeyboardInterrupt:
            outcome.append("raised")
            raise

    signal.signal(number, witness)

    if finalizer:
        thing = type("Thing", (), {"__del__": deliver})()
    else:
        thing = set()
        reference = weakref.ref(thing, deliver)
    del thing
    signal.signal(number, handler)
    assert outcome and (finalizer or reference() is None)
    return outcome[-1]


def main(stop, *command):
    losing, _, count = stop.rpartition(":")
    remaining = int(count)
    report = {"signal": None, "later": []}

    def step():
        nonlocal remaining
        remaining -= 1
        if remaining == 0:
            if not losing:
                os.kill(os.getpid(), signal.SIGKILL)
            report["signal"] = lose(finalizer=int(count) % 2 == 0)

    def watch(event, args):
        if report["signal"] and event in ("os.mkdir", "os.link", "os.rename"):
            path = args[0] if event == "os.mkdir" else args[1]
            report["later"].append([event, os.path.basename(path)])
        if event in WRITES or (
            event == "open" and args[2] & FLAGS and args[0] != os.devnull
        ):
            step()

    def fake_collect(record, current):
        current()
        expires = policy.stamp(policy.now() + timedelta(days=60))
        return CONTROLS, {"protocol": "TLSv1.3", "certificate_expires": expires}

    fsync, result = os.fsync, cli.console.result

    def counted_fsync(fd):
        step()
        fsync(fd)

    def counted_result(text):
        step()
        result(text)

    os.fsync = counted_fsync
    cli.console.result = counted_result
    workflow.collect = fake_collect
    system.complete = lambda: True  # The fake needs nothing of the system.
    tempfile.gettempdir()
    sys.addaudithook(watch)
    code = cli.main(list(command))
    if losing:
        remaining = -1
        Path.home().joinpath("lost.json").write_text(json.dumps(report))
    return code


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
