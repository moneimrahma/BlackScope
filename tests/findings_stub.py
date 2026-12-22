"""A small stand-in for the published findings commands. Not BlackScope.

It lets the evaluation adapter be tested without the real import code. Text
containing LAUNCH starts a process, which the adapter has to notice.
"""

import argparse
import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

NEXT = {
    ("external-report", "confirm"): "confirmed",
    ("external-report", "duplicate"): "duplicate",
    ("confirmed", "claim-fixed"): "remediation-claimed",
    ("duplicate", "split"): "external-report",
}
LEVELS = {"error": "high", "warning": "medium", "note": "low"}


def refuse(reason):
    print(f"Denied: {reason}", file=sys.stderr)
    raise SystemExit(2)


def read(path):
    data = json.loads(Path(path).read_text())
    if "runs" in data:
        for result in data["runs"][0]["results"]:
            yield result["ruleId"], LEVELS[result.get("level", "warning")], {}, [result]
    else:
        for item in data["findings"]:
            yield item["source_id"], item["severity"], item["claims"], item["evidence"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("words", nargs="+")
    for name in ("authorization", "by", "reason", "of", "format"):
        parser.add_argument(f"--{name}")
    parser.add_argument("--evidence", action="append", default=[])
    parser.add_argument("--stdout", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    _, command, *rest = args.words
    base = Path.home() / ".blackscope"
    if command == "init":
        name = sha256(str(len(list(base.glob("*")))).encode()).hexdigest()[:32]
        (base / name).mkdir(parents=True)
        (base / name / "state.json").write_text('{"imports": 0, "items": {}}')
        print(json.dumps({"record_id": name}))
        return
    path = base / rest[0] / "state.json"
    state = json.loads(path.read_text())
    items = state["items"]
    if command == "import":
        text = Path(rest[1]).read_text()
        if "LAUNCH" in text:
            subprocess.run(["/bin/true"], check=True)
        state["imports"] += 1
        names = []
        for key, severity, claims, evidence in read(rest[1]):
            name = "F-" + sha256(key.encode()).hexdigest()[:16]
            names.append(name)
            item = items.setdefault(
                name,
                {
                    "id": name,
                    "state": "external-report",
                    "checks": [] if evidence else ["no-evidence"],
                    "occurrences": [],
                },
            )
            item["occurrences"].append(
                {"sequence": state["imports"], "severity": severity, "claims": claims}
            )
        answer = {"sequence": state["imports"], "items": names}
    elif command == "list":
        answer = {"items": list(items.values())}
    elif command == "show":
        answer = items[rest[1]]
    elif command == "duplicates":
        answer = {"suspected": [{"items": list(items)[:2]}] if len(items) > 1 else []}
    elif command == "status":
        answer = {}
    elif command == "export":
        counts = {}
        for item in items.values():
            counts[item["state"]] = counts.get(item["state"], 0) + 1
        answer = {
            "organization": "Evaluation Example",
            "expires": "2035-01-01T00:00:00Z",
            "summary": {"counts": counts},
        }
    else:
        item = items[rest[1]]
        after = NEXT.get((item["state"], command))
        if not after or not args.reason.strip() or args.of and args.of not in items:
            refuse("not allowed")
        if command == "confirm" and not args.evidence:
            parser.error("--evidence is required")
        item["state"] = after
        answer = {"to": after}
    path.write_text(json.dumps(state))
    print(json.dumps(answer))


if __name__ == "__main__":
    main()
