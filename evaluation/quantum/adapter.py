"""Run BlackScope on the fictional projects and write results the scorer reads.

Written from the published interface only (blackscope-crypto/1), before the scanner
was finished and without reading it. This never opens a label.
"""

import argparse
import json
import os
import platform
import re
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from evaluation.quantum import projects

ADAPTER = 1
HERE = Path(__file__).parent
SCHEMA = "blackscope-crypto/1"
LIMIT = 600


class Refused(Exception):
    """The command did not give a report."""


def advice(recommendation):
    """Name the replacement that a recommendation gives."""
    text = recommendation["replacement"]
    kem, signature = "ML-KEM" in text, bool(re.search("ML-DSA|SLH-DSA", text))
    if kem and signature:
        return "by-purpose"
    return "ml-kem" if kem else "ml-dsa" if signature else "classical"


def converted(report):
    """Translate one report into the neutral format."""
    if report["schema"] != SCHEMA:
        raise Refused(f"unknown schema {report['schema']}")
    known = {row["id"]: row for row in report["recommendations"]}
    empty = {
        "classes": [],
        "purpose": None,
        "recommendations": [],
        "step": None,
        "test": False,
    }
    items = []
    for row in report["items"]:
        given = [known[name] for name in row["recommendations"]]
        orders = [one["order"] for one in given if one["order"] < 5]
        items.append(
            {
                "file": row["path"],
                "line": row["line"],
                "kind": "cryptography",
                "classes": sorted(row["classes"]),
                "purpose": row["purpose"].replace("-", " "),
                "recommendations": sorted({advice(one) for one in given}),
                "step": min(orders, default=None),
                "test": row["test_code"],
            }
        )
    for row in report["inventory"]:
        for place in row["places"]:
            where = {"file": place["path"], "line": place["line"]}
            items.append(empty | where | {"kind": "inventory"})
    for row in report["hints"]:
        where = {"file": row["path"], "line": row["line"]}
        items.append(empty | where | {"kind": "hint"})
    skipped = [
        {"path": row["path"], "reason": row["reason"]}
        for row in report["skipped"]["entries"]
    ]
    return {"items": items, "skipped": skipped}


def scan(command, folder, home):
    """Scan one project with an own home folder and return the whole report."""
    done = subprocess.run(  # noqa: S603
        [*command, "crypto", "scan", str(folder), "--confirm-permission", "--json"],
        env={"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        cwd=home,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=LIMIT,
    )
    if done.returncode:
        reason = done.stderr.decode(errors="replace").strip()[-300:]
        raise Refused(f"exit {done.returncode}: {reason}")
    return json.loads(done.stdout)


def evaluate(split, command, raw=None):
    """Scan every project. One without a report is left out, so all of it is missed."""
    results, errors, seconds = {}, [], {}
    with tempfile.TemporaryDirectory() as code, tempfile.TemporaryDirectory() as homes:
        for name in projects.write(HERE / split, code):
            home = Path(homes, name)
            home.mkdir(mode=0o700)
            started = time.perf_counter()
            try:
                report = scan(command, Path(code, name), home)
                results[name] = converted(report)
            except (
                Refused,
                ValueError,
                LookupError,
                TypeError,
                AttributeError,
                OSError,
                subprocess.TimeoutExpired,
            ) as error:
                errors.append(f"{name}: {type(error).__name__}: {error}")
                continue
            finally:
                seconds[name] = round(time.perf_counter() - started, 2)
            if raw:
                (raw / f"{split}-{name}.json").write_text(json.dumps(report, indent=1))
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {
        "adapter": ADAPTER,
        "machine": f"{platform.platform()}, {os.cpu_count()} CPUs, "
        f"Python {platform.python_version()}",
        "seconds": seconds,
        "peak_memory_bytes": used.ru_maxrss * 1024,
        "errors": errors,
        "projects": results,
    }


def installed(commit):
    """Require the installed package to be exactly the one in a commit."""

    def git(*arguments):
        return subprocess.check_output(["/usr/bin/git", *arguments])  # noqa: S603

    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise SystemExit("Give the full commit ID")
    code = "import blackscope; print(blackscope.__path__[0])"
    folder = Path(
        subprocess.check_output(  # noqa: S603
            [sys.executable, "-I", "-c", code], text=True
        ).strip()
    )
    names = git("ls-tree", "-r", "--name-only", commit, "blackscope/").decode().split()
    expected = {name.removeprefix("blackscope/") for name in names}
    actual = {
        str(path.relative_to(folder))
        for path in folder.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }
    if expected != actual or any(
        (folder / name).read_bytes() != git("show", f"{commit}:blackscope/{name}")
        for name in expected
    ):
        raise SystemExit("The installed package differs from that commit")


def main():
    parser = argparse.ArgumentParser(description="Scan the fictional projects")
    parser.add_argument("set", choices=("development", "held-out"))
    parser.add_argument("results", type=Path, help="new file for the results")
    parser.add_argument("--commit", required=True, help="full ID of the installed one")
    parser.add_argument("--raw", type=Path, help="existing folder for whole reports")
    args = parser.parse_args()
    installed(args.commit)
    command = [sys.executable, "-I", "-m", "blackscope.cli"]
    results = {"split": args.set, "scanner": f"BlackScope {args.commit}"}
    results |= evaluate(args.set, command, args.raw)
    with args.results.open("x") as output:
        json.dump(results, output, indent=1)
    for error in results["errors"]:
        print(error, file=sys.stderr)


if __name__ == "__main__":
    main()
