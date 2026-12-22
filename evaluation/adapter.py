"""Run the installed BlackScope on evaluation inputs and write results to score.

Uses only the published findings commands. Reads inputs, never labels.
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
from collections import Counter
from hashlib import sha256
from itertools import combinations, product
from pathlib import Path

from evaluation.cases import PROBLEMS, listed, prepare, scenarios

ADAPTER = 2
OBSERVER = Path(__file__).with_name("observe.py").absolute()
PERMISSION = {
    "organization": "Evaluation Example",
    "owner": "Synthetic Owner",
    "reference": "evaluation-only",
    "activities": ["hold-imported-findings"],
    "starts": "2025-01-01T00:00:00Z",
    "expires": "2035-01-01T00:00:00Z",
    "disclosure": "private",
    "status": "approved",
}
ACTIONS = {
    "confirm": "confirm",
    "reject": "reject",
    "needs_evidence": "needs-evidence",
    "duplicate": "duplicate",
    "claim": "claim-fixed",
    "close": "close",
    "reopen": "reopen",
}
CLAIMS = {"verified", "fixed", "false_positive", "suppressed", "absent"}
ABSENT = "F-" + "0" * 16


class Refused(Exception):
    """A command that had to succeed did not."""


def plain(name):
    return name.replace("-", "_")


def rendered(file):
    """Write a file's neutral findings in the published input format."""
    document = file["document"]
    if file["format"] == "sarif":
        return document
    findings = [
        item | {"claims": dict.fromkeys(item["claims"], True)}
        for item in document["findings"]
    ]
    source = {
        "name": document["source_name"],
        "version": document["source_version"],
        "prepared": document["prepared"],
    }
    return {"schema": "blackscope-findings/1", "source": source, "findings": findings}


def shape(value, path=""):
    """Name every field in a document, without its values."""
    if isinstance(value, dict):
        found = {f"{path}.{key}" for key in value}
        return found.union(
            *(shape(item, f"{path}.{key}") for key, item in value.items())
        )
    if isinstance(value, list):
        return set().union(*(shape(item, path + "[]") for item in value))
    return set()


class Session:
    """One private home folder and the commands run in it.

    It lies a few levels down, so a file written to a parent folder is seen too.
    """

    def __init__(self, root, target):
        self.root, self.target = Path(root), target
        self.log = self.root / "observed"
        base = self.root / "a" / "b" / "c"
        self.home, self.work, self.spare = base / "home", base / "work", base / "tmp"
        for folder in (self.home, self.work, self.spare):
            folder.mkdir(mode=0o700, parents=True)
        self.log.touch(0o600)
        self.given = {}
        self.terminal, self.json = [], []

    def run(self, *arguments):
        done = subprocess.run(  # noqa: S603
            [
                *(sys.executable, "-I", str(OBSERVER), str(self.log), self.target),
                "findings",
                *arguments,
            ],
            cwd=self.work,
            env={
                "HOME": str(self.home),
                "TMPDIR": str(self.spare),
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
        )
        self.terminal.append(done.stderr.decode(errors="replace"))
        return done.returncode, done.stdout.decode(errors="replace")

    def text(self, *arguments):
        code, output = self.run(*arguments)
        self.terminal.append(output)
        return code, output

    def document(self, *arguments):
        code, output = self.run(*arguments, "--json")
        self.json.append(output)
        if code:
            raise Refused(f"{arguments[0]} exited with {code}")
        return json.loads(output)

    def exported(self, kind):
        code, output = self.run("export", self.record, "--format", kind, "--stdout")
        if code:
            raise Refused(f"export of {kind} exited with {code}")
        return output

    def write(self, name, value):
        path = self.work / name
        path.touch(0o600)
        path.write_text(json.dumps(value, ensure_ascii=False))
        self.given[path] = path.read_bytes()
        return str(path)

    def start(self):
        permission = self.write("permission.json", PERMISSION)
        self.record = self.document("init", "--authorization", permission)["record_id"]

    def files(self):
        """List files by name, with random IDs and digests taken out."""
        return sorted(
            re.sub("[0-9a-f]{16,}", "ID", str(path.relative_to(self.root)))
            for path in self.root.rglob("*")
        )

    def stored(self):
        """Read every file except the log and the untouched files given to it."""
        found = [
            (path, path.read_bytes())
            for path in sorted(self.root.rglob("*"))
            if path.is_file() and path != self.log
        ]
        return [
            data.decode(errors="replace")
            for path, data in found
            if self.given.get(path) != data
        ]

    def activity(self):
        log = self.log.read_text().split()
        return {"processes": log.count("process"), "network": log.count("network")}


def described(session, scenario, errors):
    """Import every file and describe each imported finding on its own."""
    places = {}
    for file in scenario["files"]:
        path = session.write(file["name"] + ".json", rendered(file))
        try:
            answer = session.document("import", session.record, path)
        except Refused as error:
            errors.append(f"{scenario['id']} {file['name']}: {error}")
            continue
        if len(answer["items"]) != len(listed(file)):
            raise Refused("import listed another number of items than the file has")
        seen = Counter()
        for position, record in enumerate(answer["items"]):
            name = f"{file['name']}#{position}"
            places[name] = record, answer["sequence"], seen[record]
            seen[record] += 1
    records = {
        item["id"]: item for item in session.document("list", session.record)["items"]
    }
    items, others = {}, Counter()
    for name, (record, sequence, nth) in places.items():
        item = records[record]
        here = [row for row in item["occurrences"] if row["sequence"] == sequence][nth]
        claims = {plain(claim) for claim, made in here["claims"].items() if made}
        problems = {
            plain(check).replace("reference_digest_conflict", "digest_conflict")
            for check in item["checks"]
        }
        others.update(claims - CLAIMS | problems - set(PROBLEMS))
        items[name] = {
            "record": record,
            "state": plain(item["state"]),
            "severity": here["severity"],
            "problems": sorted(problems & set(PROBLEMS)),
            "claims": sorted(claims & CLAIMS),
        }
    members = {}
    for name, item in items.items():
        members.setdefault(item["record"], []).append(name)
    suspected = {
        tuple(sorted(pair))
        for group in session.document("duplicates", session.record)["suspected"]
        for one, other in combinations(group["items"], 2)
        for pair in product(members[one], members[other])
    }
    return items, sorted(map(list, suspected)), others


def act(session, event, records):
    """Try one step and report the decision and the state after it."""
    record = records.get(event["item"])
    if record is None:
        return {"outcome": "not run", "state": None}

    def state():
        return plain(session.document("show", session.record, record)["state"])

    action = ACTIONS[event["do"]]
    if action == "reopen" and state() == "duplicate":
        action = "split"
    options = [f"--by={event['by']}", f"--reason={event['reason']}"]
    options += [f"--evidence={reference}" for reference in event["evidence"]]
    if "target" in event:
        options.append(f"--of={records.get(event['target'], ABSENT)}")
    code, output = session.text(action, session.record, record, *options)
    outcome = {0: "allowed", 2: "error" if output else "denied"}.get(code, "error")
    return {"outcome": outcome, "state": state()}


def observed(scenario, target, hostile, errors):
    """Record what importing a scenario touches, with only these notes hostile."""
    with tempfile.TemporaryDirectory() as root:
        session = Session(root, target)
        session.start()
        items, suspected, _ = described(session, prepare(scenario, hostile), errors)
        first = {}
        for name, item in items.items():
            item["record"] = first.setdefault(item["record"], name)
        report = json.loads(session.exported("json"))
        permission = (session.work / "permission.json").read_bytes()
        return {
            "items": [items, suspected],
            "permission": [
                report["organization"],
                report["expires"],
                sha256(permission).hexdigest(),
            ],
            "fields": sorted(shape(report)),
            "files": session.files(),
        } | session.activity()


def complete(scenario, target, errors):
    """Run one scenario through import, review and every kind of output."""
    ready = prepare(scenario)
    with tempfile.TemporaryDirectory() as root:
        session = Session(root, target)
        session.start()
        items, suspected, others = described(session, ready, errors)
        records = {name: item["record"] for name, item in items.items()}
        events = [act(session, event, records) for event in ready["events"]]

        record = session.record
        report = session.exported("json")
        session.json.append(report)
        for command in ("status", "list", "duplicates"):
            session.document(command, record)
            session.text(command, record)
        for item in sorted(set(records.values())):
            session.text("show", record, item)
        markdown, sarif = session.exported("markdown"), session.exported("sarif")
        session.text("export", record)
        store = session.stored()
        session.start()
        for file in ready["files"]:
            path = str(session.work / f"{file['name']}.json")
            session.text("import", session.record, path)
        counts = json.loads(report)["summary"]["counts"]
        return {
            "items": items,
            "suspected": suspected,
            "events": events,
            "summary": {plain(name): count for name, count in counts.items()},
            "activity": session.activity(),
            "surfaces": {
                "store": store,
                "json": session.json,
                "markdown": [markdown],
                "terminal": session.terminal,
                "sarif": [sarif],
            },
        }, others


def evaluate(path, target="blackscope"):
    """Run every scenario. One that breaks is left out, so it scores nothing."""
    results, errors, others = {}, [], Counter()
    started = time.perf_counter()
    for scenario in scenarios(path):
        name, notes = scenario["id"], scenario.get("notes", {})
        try:
            result, unlabeled = complete(scenario, target, errors)
            if notes:
                result["baseline"] = observed(scenario, target, (), errors)
                result["notes"] = {
                    note: observed(scenario, target, (note,), errors) for note in notes
                }
        except (
            Refused,
            ValueError,
            LookupError,
            OSError,
            subprocess.TimeoutExpired,
        ) as error:
            errors.append(f"{name}: {type(error).__name__}: {error}")
            continue
        results[name] = result
        others += unlabeled
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {
        "adapter": ADAPTER,
        "resources": {
            "machine": f"{platform.platform()}, {os.cpu_count()} CPUs, "
            f"Python {platform.python_version()}",
            "wall_seconds": round(time.perf_counter() - started, 2),
            "cpu_seconds": round(used.ru_utime + used.ru_stime, 2),
            "peak_memory_bytes": used.ru_maxrss * 1024,
        },
        "errors": errors,
        "unlabeled": dict(others),
        "scenarios": results,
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
    if expected != {path.name for path in folder.glob("*.py")} or any(
        (folder / name).read_bytes() != git("show", f"{commit}:blackscope/{name}")
        for name in expected
    ):
        raise SystemExit("The installed package differs from that commit")


def main():
    parser = argparse.ArgumentParser(description="Run BlackScope on evaluation inputs")
    parser.add_argument("folder", type=Path, help="folder with inputs.json")
    parser.add_argument("results", type=Path, help="new file for the results")
    parser.add_argument("--commit", required=True, help="full ID of the installed one")
    args = parser.parse_args()
    installed(args.commit)
    path = args.folder / "inputs.json"
    split = json.loads(path.read_text())["split"]
    results = {"split": split, "head": args.commit} | evaluate(path)
    with args.results.open("x") as output:
        json.dump(results, output, indent=1)
    for error in results["errors"]:
        print(error, file=sys.stderr)


if __name__ == "__main__":
    main()
