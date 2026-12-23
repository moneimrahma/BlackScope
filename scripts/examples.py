"""Check the example reports in examples/reports, or write them again.

Runs scripts/demo.py, and then blackscope check on examples/code_check, with the
source in this checkout and an empty temporary home.
Only the clock, the random IDs, the version and the test certificate's end date are
fixed, so the same code always writes the same files. Everything else is the normal
command.
"""

import argparse
import difflib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "examples/reports"
CODE = ROOT / "examples/code_check"
START = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
LAUNCHER = """#!{python}
import sys
sys.path.insert(0, {root!r})
from scripts.examples import command
sys.exit(command({clock!r}))
"""


def command(clock):
    """Run one blackscope command, one minute after the previous one."""
    import ssl
    import uuid

    from blackscope import policy

    clock = Path(clock)
    ids = iter(range(1, 100))

    def advance(_=None):
        clock.write_text(str(int(clock.read_text()) + 1))

    def now():
        return START + timedelta(minutes=int(clock.read_text()))

    advance()
    policy.now = now
    uuid.uuid4 = lambda: uuid.UUID(int=next(ids))
    expiry = (START + timedelta(days=1)).timestamp()
    ssl.cert_time_to_seconds = lambda _: expiry

    from blackscope import check_report, cli, rehearsal

    check_report.version = lambda: "example"

    rehearsal.time = SimpleNamespace(monotonic=rehearsal.time.monotonic, sleep=advance)
    return cli.main()


def minutes_of_the_demo():
    """The saved check came one minute after the last command of the demo."""
    saved = json.loads((REPORTS / "code-check.json").read_text())["date"]
    return (datetime.fromisoformat(saved) - START) // timedelta(minutes=1) - 1


def generate(demo=True):
    """Return the demo's output and the example files it leads to. Without the demo, only
    the files of the check, which are the same on every system."""
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        clock = home / "clock"
        clock.write_text("0" if demo else str(minutes_of_the_demo()))
        launcher = home / "bin/blackscope"
        launcher.parent.mkdir()
        launcher.write_text(
            LAUNCHER.format(python=sys.executable, root=str(ROOT), clock=str(clock))
        )
        launcher.chmod(0o700)

        def run(home, *command):
            done = subprocess.run(
                command,
                env={
                    "HOME": str(home),
                    "PATH": f"{launcher.parent}{os.pathsep}/usr/bin",
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            if done.returncode:
                raise SystemExit(f"{done.stdout}{Path(command[-1]).name} failed.")
            return done.stdout

        output, files = "", {}
        if demo:
            output = run(home, sys.executable, str(ROOT / "scripts/demo.py"))
            paths = [
                Path(line.strip())
                for line in output.splitlines()
                if line.startswith(f"    {home}")
            ]
            review, _, *exports = paths
            files = {
                "configuration-review.md": review.read_bytes(),
                "configuration-review.json": review.with_suffix(".json").read_bytes(),
            }
            files |= {path.name: path.read_bytes() for path in exports}
        # A copy, so that the commit of this checkout is not in the result.
        other = home / "check"
        code = shutil.copytree(CODE, other / CODE.name)
        summary = run(other, str(launcher), "check", "--confirm-permission", str(code))
        record = other / ".blackscope" / summary.split()[0]
        files |= {
            "code-check.txt": summary.encode(),
            "code-check.md": (record / "check-report.md").read_bytes(),
            "code-check.json": (record / "check-report.json").read_bytes(),
            "code-check-brief.txt": (record / "brief.txt").read_bytes(),
        }
        return output, files


def differences(files):
    lines = []
    for name, data in sorted(files.items()):
        path = REPORTS / name
        saved = path.read_text().splitlines() if path.exists() else []
        lines += difflib.unified_diff(
            saved, data.decode().splitlines(), f"saved/{name}", f"now/{name}", "", "", 1
        )
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="replace the examples")
    args = parser.parse_args()
    _, files = generate()
    lines = differences(files)
    if args.write:
        REPORTS.mkdir(exist_ok=True)
        for name, data in files.items():
            (REPORTS / name).write_bytes(data)
        print("Read the difference. If it is right, set this in scripts/audit.py:\n")
        print("EXAMPLE_DIGESTS = {")
        for name, data in sorted(files.items()):
            print(f'    "{name}": "{sha256(data).hexdigest()}",')
        print("}")
    elif lines:
        print("\n".join(lines))
        raise SystemExit(
            "The examples are out of date. If the change is intended, run: "
            "python scripts/examples.py --write"
        )
    else:
        print(f"{len(files)} examples match.")


if __name__ == "__main__":
    main()
