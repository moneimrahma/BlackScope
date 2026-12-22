"""Stands in for Opengrep. It scans nothing and copies prepared results.

Tests place a copy named opengrep, with a plan.json beside it. What it was started
with goes to started.json.
"""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

here = Path(__file__).resolve().parent
plan = json.loads((here / "plan.json").read_text())
if sys.argv[1:] == ["--version"]:
    print(plan["version"])
    sys.exit()
started = {"arguments": sys.argv[1:], "environment": dict(os.environ)}
started["folder"] = os.getcwd()
(here / "started.json").write_text(json.dumps(started))
print(plan.get("messages", ""), file=sys.stderr)
if plan.get("hang"):
    child = subprocess.Popen(["/bin/sleep", "1000"])
    (here / "running.new").write_text(f"{os.getpid()} {child.pid}")
    (here / "running.new").rename(here / "running")
    time.sleep(1000)
for option, name in (("--output=", "sarif"), ("--json-output=", "json")):
    (target,) = (a.removeprefix(option) for a in sys.argv if a.startswith(option))
    if (here / name).exists():
        Path(target).write_bytes((here / name).read_bytes())
if plan.get("signal"):
    os.kill(os.getpid(), signal.SIGKILL)
sys.exit(plan["code"])
