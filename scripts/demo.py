"""Run the BlackScope demonstration: fictional data only, no network.

Reviews the configuration of a fictional web application before and after a fix,
then works through findings that somebody else prepared. It calls the installed
blackscope command and prints every command it runs. The results are ordinary
private records in ~/.blackscope. Nothing is deleted or sent.
"""

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INPUTS = ROOT / "examples/findings"
FOLLOW = "docs/tutorial.md"
STEPS = 6


class Stopped(Exception):
    pass


def locate():
    installed = Path.home() / ".local/bin/blackscope"
    found = shutil.which("blackscope") or (installed.exists() and str(installed))
    if not found:
        raise Stopped("Install BlackScope first: python3 scripts/install.py")
    return found


def layout(words):
    """Break a long command between options, as a person would type it."""
    parts = [["blackscope"]]
    for word in words:
        if word.startswith("--"):
            parts.append([])
        parts[-1].append(word if word.startswith("$") else shlex.quote(word))
    lines = [""]
    for part in map(" ".join, parts):
        if lines[-1] and len(lines[-1]) + len(part) > 70:
            lines[-1] += " \\"
            lines.append("   ")
        lines[-1] = f"{lines[-1]} {part}" if lines[-1] else part
    return lines


class Demo:
    def __init__(self, command):
        self.command = command
        self.names = {}
        self.number = 0

    def step(self, title, text):
        self.number += 1
        print(f"[{self.number}/{STEPS}] {title}")
        print(textwrap.indent(textwrap.fill(text, 74), "  ") + "\n")

    def remember(self, name, value):
        self.names[f"${name}"] = value
        print(f"  $ {name}={value}\n")

    def run(self, *words, expect=0, show=True):
        for line in layout(words):
            print(f"  {'$ ' if line.startswith('blackscope') else '  '}{line}")
        sys.stdout.flush()
        started = time.monotonic()
        done = subprocess.run(
            [self.command, *(self.names.get(word, word) for word in words)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        elapsed = time.monotonic() - started
        if done.returncode != expect:
            print(textwrap.indent(done.stdout + done.stderr, "    "))
            raise Stopped(
                f"The demo stopped at step {self.number}: exit code "
                f"{done.returncode}, expected {expect}."
            )
        if show:
            print(textwrap.indent(done.stdout + done.stderr, "    "), end="")
        print(f"    ({elapsed:.1f} s)\n", flush=True)
        return done.stdout


def configuration(demo):
    demo.step(
        "Review a configuration",
        "A fictional web application starts on this computer, answers one request "
        "and stops. BlackScope records which browser and cookie settings the "
        "response carried and writes a private report. Then the same happens with "
        "corrected settings, and the two are compared.",
    )
    result = json.loads(demo.run("rehearse", show=False))
    statuses = [control["status"] for control in result["controls"].values()]
    gaps = [c["before"] for c in result["controls"].values()].count(False)
    left = [c["after"] for c in result["controls"].values()].count(False)
    print(f"    Settings missing before the fix: {gaps}. After it: {left}.")
    print(
        f"    {statuses.count('unknown')} more could only be read the second time. "
        "They count as unknown, not as fixed."
    )
    print("    A missing setting is a point to decide on, not a vulnerability.\n")
    return result["before"], result["after"]


def items(demo):
    print("  The same list as JSON, to pick out the item IDs:\n")
    listing = json.loads(demo.run("findings", "list", "$record", "--json", show=False))
    return {item["title"]: item["id"] for item in listing["items"]}


def findings(demo, inputs):
    demo.step(
        "Import findings that somebody else prepared",
        "Two fictional files: a manual review, and the output of a scanner. "
        "BlackScope did not find any of this. It needs a permission file first, "
        "and removes some kinds of private data, here an email address.",
    )
    record = demo.run(
        "findings", "init", "--authorization", f"{inputs}/permission.json"
    ).strip()
    demo.remember("record", record)
    for name in ("review.json", "scan.sarif"):
        demo.run("findings", "import", "$record", f"{inputs}/{name}")

    demo.step(
        "See what supports them",
        "Everything starts as an external report, whatever the source claims. "
        "One finding says it is critical and fixed but shows no evidence. Two "
        "look like the same problem, and a person has to decide.",
    )
    demo.run("findings", "list", "$record")
    ids = items(demo)
    demo.remember("booking", ids["Members can open another member's booking"])
    demo.remember("repeat", ids["Missing owner check"])
    demo.remember("signin", ids["Sign-in form accepts unlimited attempts"])
    demo.run("findings", "duplicates", "$record")

    demo.step(
        "Record what people decided",
        "Ann merges the repeat, confirms the booking problem and "
        "asks for evidence on the sign-in one. Bo says the booking problem is "
        "fixed. The debug finding stays unreviewed.",
    )
    ann = ("--by", "Ann Lee", "--reason")
    demo.run(
        *("findings", "duplicate", "$record", "$repeat", "--of", "$booking"),
        *(*ann, "Same missing owner check"),
    )
    demo.run(
        *("findings", "confirm", "$record", "$booking"),
        *(*ann, "Reproduced from the notes"),
        *("--evidence", "evidence/ex-1-notes.txt"),
    )
    demo.run(
        *("findings", "needs-evidence", "$record", "$signin"),
        *(*ann, "Rated critical without any evidence"),
    )
    demo.run(
        *("findings", "claim-fixed", "$record", "$booking"),
        *("--by", "Bo Kim", "--reason", "Owner check added"),
    )

    demo.step(
        "Close it under a second name",
        "Bo cannot close his own fix, so the first command is refused. That is "
        "expected. Cy, who was not involved, retests and closes it. BlackScope "
        "records names and evidence references as typed. It does not verify them.",
    )
    close = ("findings", "close", "$record", "$booking", "--by")
    retest = ("--reason", "Retested with two members", "--evidence", "retest/ex-1.txt")
    demo.run(*close, "Bo Kim", *retest, expect=2)
    demo.run(*close, "Cy Fox", *retest)
    demo.run("findings", "export", "$record")
    return record


def main():
    started = time.monotonic()
    if (sys.platform, os.uname().machine) != ("linux", "x86_64"):
        raise Stopped(
            "The demonstration works only on Linux with x86-64, because it runs "
            "rehearse. Here you can check fictional code instead: "
            "blackscope check examples/code_check --confirm-permission"
        )
    demo = Demo(locate())
    print("BlackScope demonstration. Fictional data only, no network.")
    print("Results are kept as private records in ~/.blackscope.\n")
    demo.step(
        "Check this computer", "Looks at versions and permissions. Changes nothing."
    )
    demo.run("doctor")
    before, after = configuration(demo)
    with tempfile.TemporaryDirectory(prefix="blackscope-demo-") as inputs:
        for path in INPUTS.iterdir():
            copy = Path(inputs) / path.name
            copy.touch(mode=0o600)
            copy.write_bytes(path.read_bytes())
        record = findings(demo, inputs)

    records = Path.home() / ".blackscope"
    print(f"Done in {time.monotonic() - started:.0f} seconds. Now read the reports:\n")
    print("  Configuration review, before the fix and after it")
    print(f"    {records / before / 'report.md'}")
    print(f"    {records / after / 'report.md'}")
    print("  Imported findings, for people, scripts and other security tools")
    for name in ("findings.md", "findings.json", "findings.sarif"):
        print(f"    {records / record / name}")
    if not shutil.which("blackscope"):
        print("\nTo use blackscope yourself, run this in each new terminal first:")
        print('  export PATH="$HOME/.local/bin:$PATH"')
    print(f"\nWhat they mean, what to try next and how to clean up: {FOLLOW}")


if __name__ == "__main__":
    try:
        main()
    except Stopped as error:
        raise SystemExit(f"{error}") from None
    except KeyboardInterrupt:
        print("\nStopped. To see what was saved: blackscope status", file=sys.stderr)
        raise SystemExit(130) from None
