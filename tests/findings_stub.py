"""A small stand-in for the published findings commands. Not BlackScope.

It lets the evaluation adapter be tested without the real import code. Text
containing LAUNCH starts a process and SPILL writes files outside the record.
The adapter has to notice both.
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
STATES = ("external-report", "needs-evidence", "confirmed", "remediation-claimed")
STATES += ("closed", "false-positive", "duplicate")
LABELS = (
    "External reports awaiting review",
    "Needs evidence",
    "Confirmed by a named reviewer",
    "Fixes claimed, waiting for a second person",
    "Closed after review under a second name",
    "Rejected as false positive",
    "Marked as duplicates",
)
LEVELS = {"error": "high", "warning": "medium", "note": "low"}


def refuse(reason):
    print(f"Denied: {reason}", file=sys.stderr)
    raise SystemExit(2)


def read(path):
    data = json.loads(Path(path).read_text())
    if "runs" in data:
        for result in data["runs"][0]["results"]:
            level = LEVELS[result.get("level", "warning")]
            yield result["ruleId"], level, {}, [result], {}
    else:
        for item in data["findings"]:
            text = {key: item[key] for key in ("title", "description", "remediation")}
            key, severity = item["source_id"], item["severity"]
            yield key, severity, item["claims"], item["evidence"], text


def exported(record, items, form):
    counts = dict.fromkeys(STATES, 0)
    for item in items:
        counts[item["state"]] += 1
    if form == "markdown":
        lines = [
            "# Report",
            "",
            "## Summary",
            "",
            *(f"| {k} | {n} |" for k, n in zip(LABELS, counts.values(), strict=True)),
        ]
        for item in items:
            lines += ["", f"### {item['id']}: {item.get('title')}", ""]
            lines += [f"- State: {item['state']}", "", item.get("description", "")]
            lines += [item.get("remediation", "")]
        return "\n".join(lines)
    if form == "sarif":
        rows = [
            {"properties": {"blackscope/id": i["id"], "blackscope/state": i["state"]}}
            for i in items
        ]
        return json.dumps({"runs": [{"results": rows}]})
    return json.dumps(
        {
            "schema": "blackscope-findings-report/1",
            "record_id": record,
            "organization": "Evaluation Example",
            "expires": "2035-01-01T00:00:00Z",
            "summary": {"counts": counts},
            "items": items,
        }
    )


def spoken(command, answer, items):
    """Give the lines that list, show and status print for people."""
    if command == "status":
        states = [item["state"] for item in items]
        rows = zip(STATES, LABELS, strict=True)
        return "\n".join(f"  {states.count(s):>5}  {label}" for s, label in rows)
    shown = items if command == "list" else [answer]
    lines = [f"{i['id']}  {i['state']}, reported as {i['severity']}" for i in shown]
    if command == "show":
        lines.append("Conflicts between reports: none")
        for entry in answer["history"]:
            lines += [entry["by"], entry["reason"], *entry["evidence"]]
        lines += [answer.get(name, "") for name in ("title", "description")]
        lines.append(answer.get("remediation", ""))
    return "\n".join(lines)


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
            subprocess.run(["/bin/sh", "-c", ":"], check=True)
        if "SPILL" in text:
            (base / "debug.log").write_text("spilled beside")
            Path("../../stray.txt").write_text("spilled above")
        state["imports"] += 1
        names = []
        for key, severity, claims, evidence, text in read(rest[1]):
            name = "F-" + sha256(key.encode()).hexdigest()[:16]
            names.append(name)
            item = items.setdefault(
                name,
                {
                    "id": name,
                    "state": "external-report",
                    "checks": ["possible-secret"] if evidence else ["no-evidence"],
                    "occurrences": [],
                    "severity": severity,
                    "conflicts": [],
                    "location": None,
                    "history": [],
                    **text,
                },
            )
            item["occurrences"].append(
                {"sequence": state["imports"], "severity": severity, "claims": claims}
            )
        answer = {"sequence": state["imports"], "items": names}
        answer |= {"file_sha256": "", "redactions": {}}
    elif command == "list":
        answer = {"items": list(items.values())}
    elif command == "show":
        answer = items[rest[1]]
    elif command == "duplicates":
        answer = {"suspected": [{"items": list(items)[:2]}] if len(items) > 1 else []}
    elif command == "status":
        answer = {}
    elif command == "export":
        print(exported(rest[0], list(items.values()), args.format))
        return
    else:
        item = items[rest[1]]
        after = NEXT.get((item["state"], command))
        if not after or not args.reason.strip() or args.of and args.of not in items:
            refuse("not allowed")
        if command == "confirm" and not args.evidence:
            parser.error("--evidence is required")
        item["state"] = after
        entry = {"by": args.by, "reason": args.reason, "evidence": args.evidence}
        item["history"].append(entry | {"to": after})
        answer = {"to": after}
    path.write_text(json.dumps(state))
    if not args.json and command in ("list", "show", "status"):
        print(spoken(command, answer, list(items.values())))
    else:
        print(json.dumps(answer))


if __name__ == "__main__":
    main()
