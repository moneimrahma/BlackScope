"""Run every test module in a process of its own, several side by side.

CI splits the modules over jobs with --part. --check shows that no module is left out.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

WORKFLOW = Path(".github/workflows/checks.yml")
LONGEST = 480  # seconds for one module, so that one that hangs is named
# Measured in CI. Only the balance depends on these numbers, so they may be old.
SECONDS = {
    "recovery": 95, "combined": 46, "stopping": 38, "findings": 38, "crypto_python": 35,
    "ownership": 32, "crypto_check": 29, "findings_correctness": 25, "crypto_java": 22,
    "weakness_settings": 21, "cli": 16, "weakness_fields": 14, "crypto_javascript": 12,
    "crypto_settings": 11, "evaluation": 10, "check": 10, "repository": 10,
    "examples": 8, "crypto_go": 8, "findings_redaction": 7, "killed": 7,
    "weakness_java_shapes": 5,
}  # fmt: skip
NEW = 3  # for a module that is not listed


def modules():
    found = sorted(path.as_posix() for path in Path("tests").glob("test*.py"))
    everywhere = sorted(path.as_posix() for path in Path("tests").rglob("test*.py"))
    if not found or found != everywhere:
        raise SystemExit("Keep every test module directly in tests")
    return found


def seconds(module):
    return SECONDS.get(Path(module).stem.removeprefix("test_"), NEW)


def split(names, count):
    """Give the longest module that is left to the part with the least to do."""
    parts = [[] for _ in range(count)]
    for name in sorted(names, key=lambda name: (-seconds(name), name)):
        min(parts, key=lambda part: sum(map(seconds, part))).append(name)
    return parts


def check(workflow):
    """The jobs of CI must run every part, and the parts together every module."""
    matrices = re.findall(r"(?m)^ +part: \[([0-9, ]+)\]$", workflow)
    counts = re.findall(r'run_tests\.py --part "\$PART/([0-9]+)"', workflow)
    if not counts or len(counts) != len(matrices):
        raise SystemExit("Each job that runs a part needs a list of all parts")
    names = modules()
    for matrix, count in zip(matrices, map(int, counts), strict=True):
        if [int(part) for part in matrix.split(",")] != [*range(1, count + 1)]:
            raise SystemExit(f"CI does not run all {count} parts of the tests")
        if sorted(name for part in split(names, count) for name in part) != names:
            raise SystemExit("A test module is in no part or in two")
    print(f"{len(names)} test modules, each in one of the parts that CI runs")


def run(module):
    """(module, number of tests or None after a failure, seconds, output)"""
    start = time.monotonic()
    with tempfile.TemporaryFile() as output:
        try:
            code = subprocess.run(
                [sys.executable, "-m", "unittest", "-v", module],
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                timeout=LONGEST,
                check=False,
            ).returncode
        except subprocess.TimeoutExpired:
            code = f"none within {LONGEST} seconds"
        output.seek(0)
        text = output.read().decode(errors="replace")
    ran = re.findall(r"(?m)^Ran ([0-9]+) tests? in ", text)
    if code != 0 or not ran:
        text += f"\n{module} failed with exit code {code}\n"
        return module, None, time.monotonic() - start, text
    return module, int(ran[-1]), time.monotonic() - start, text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--part", metavar="NUMBER/COUNT")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        return check(WORKFLOW.read_text())
    number, count = 1, 1
    if args.part:
        match = re.fullmatch(r"([1-9][0-9]?)/([1-9][0-9]?)", args.part)
        if not match or int(match[1]) > int(match[2]):
            parser.error("--part needs a number and a count, such as 1/2")
        number, count = int(match[1]), int(match[2])
    chosen = split(modules(), count)[number - 1]
    total, failed = 0, []
    with ThreadPoolExecutor(os.cpu_count() or 2) as pool:
        for module, tests, took, text in pool.map(run, chosen):
            if tests is None:
                failed.append(module)
                print(text, flush=True)
            else:
                skipped = re.findall(r"(?m)^OK \((.*)\)$", text)
                more = f" ({skipped[-1]})" if skipped else ""
                print(f"{took:6.1f} s  {tests:4} tests  {module}{more}", flush=True)
                total += tests
    print(f"Ran {total} tests in {len(chosen) - len(failed)} modules")
    if failed:
        raise SystemExit("Failed: " + ", ".join(failed))
    return None


if __name__ == "__main__":
    main()
