"""Run one command while logging the processes and connections Python starts."""

import os
import runpy
import sys
from importlib.metadata import entry_points

STARTED = ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork")
CONNECTED = ("socket.connect", "socket.bind", "socket.sendto", "socket.getaddrinfo")


def main():
    log, target, *arguments = sys.argv[1:]
    output = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)

    started = []

    def note(event, args):
        if event == "os.posix_spawn" and started == [args[0]]:
            started.clear()  # Newer Python reports the same subprocess twice.
            return
        if event == "subprocess.Popen":
            started[:] = [args[0]]
        if event in STARTED or event.startswith("pty."):
            os.write(output, b"process\n")
        elif event in CONNECTED:
            os.write(output, b"network\n")

    sys.argv = [target, *arguments]
    sys.addaudithook(note)
    if target == "blackscope":
        (command,) = entry_points(group="console_scripts", name=target)
        run = command.load()
    else:

        def run():
            runpy.run_path(target, run_name="__main__")

    sys.exit(run())


if __name__ == "__main__":
    main()
