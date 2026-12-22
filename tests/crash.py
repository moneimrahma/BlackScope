"""Run one real command and SIGKILL this process just before write number N."""

import os
import signal
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from blackscope import cli, policy, workflow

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


def main(stop, *command):
    remaining = int(stop)

    def step():
        nonlocal remaining
        remaining -= 1
        if remaining == 0:
            os.kill(os.getpid(), signal.SIGKILL)

    def watch(event, args):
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
    tempfile.gettempdir()
    sys.addaudithook(watch)
    return cli.main(list(command))


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
