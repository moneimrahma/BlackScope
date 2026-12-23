"""Run every test module in a process of its own, on half of the cores."""

import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LONGEST = 480  # seconds for one module, so that one that hangs is named
# These take longest in CI. Started first, they do not end up alone at the end.
SLOW = (
    "recovery", "combined", "stopping", "findings", "crypto_python", "ownership",
    "crypto_check", "findings_correctness", "crypto_java", "weakness_settings",
)  # fmt: skip

# The first line of a description may stand between the name and the result.
SKIPPED = re.compile(
    r"^ *test_\w+ \((?:tests\.)?([\w.]+)\)(?:(?! \.\.\. ).)*"
    r"(?:\n(?! *test_\w+ \().*)? \.\.\. skipped (['\"])(.*)\2$",
    re.M,
)


def modules():
    first = {f"tests/test_{name}.py": place for place, name in enumerate(SLOW)}
    found = sorted(path.as_posix() for path in Path("tests").glob("test_*.py"))
    return sorted(found, key=lambda name: first.get(name, len(first)))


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
    tests = int(ran[-1]) if code == 0 and ran else None
    if tests is None:
        text += f"\n{module} failed with exit code {code}\n"
    return module, tests, time.monotonic() - start, text


def main():
    total, failed, names, reasons = 0, [], modules(), {}
    # Some tests limit the time of the processor, and two cores are often two halves of one.
    with ThreadPoolExecutor(max(2, (os.cpu_count() or 2) // 2)) as pool:
        for module, tests, took, text in pool.map(run, names):
            if tests is None:
                failed.append(module)
                print(text, flush=True)
                continue
            skipped = re.findall(r"(?m)^OK (\(.*\))$", text)
            for test, _, reason in SKIPPED.findall(text):
                reasons.setdefault(reason, []).append(test)
            print(f"{took:6.1f} s {tests:4} tests {module}", *skipped, flush=True)
            total += tests
    for reason, tests in reasons.items():
        print(f"\nSkipped here, because {reason}:")
        print(*(f"  {test} ({n})" for test, n in Counter(tests).items()), sep="\n")
    print(f"Ran {total} tests in {len(names) - len(failed)} of {len(names)} modules")
    if failed or not names:
        raise SystemExit("Failed: " + (", ".join(failed) or "no test was found"))


if __name__ == "__main__":
    main()
