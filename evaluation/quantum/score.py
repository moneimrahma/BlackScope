"""Score one scan of the fictional projects against the frozen labels.

Results are JSON: split, scanner, and projects by name. Each project has items and
skipped. An item has file, line (null if the tool gives none), kind, classes,
purpose, recommendations, step and test. Its kind is "cryptography" for what the
tool raises, "inventory" for cryptography it only lists, or "hint". A
recommendation is ml-kem, ml-dsa, by-purpose or classical. A skipped entry has the
path of a file or folder. There is no combined score.

Lines that the first contract left open were labeled later, in rulings. They are
scored apart and never change the figures of the frozen set.

Scorer 2 raises a false alarm for an item with another class on a line where two
items together give both classes of a label. Scorer 1 dropped it.
"""

import argparse
import json
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path, PurePosixPath

from evaluation.score import ratio

SCORER = 2
HERE = Path(__file__).parent
CLASSES = {"quantum-vulnerable", "outdated", "post-quantum", "unknown"}
PURPOSES = {"key exchange or encryption", "signature", "certificate", "unknown"}
ADVICE = {"ml-kem", "ml-dsa", "by-purpose", "classical"}
KINDS = {"cryptography", "inventory", "hint"}
FIELDS = {"file", "line", "kind", "classes", "purpose", "recommendations"}
FIELDS |= {"step", "test"}
OUTCOMES = ("found", "wrong class", "wrong line", "missed")
NEAR = 10


def frozen():
    """Refuse held-out files and later labels that differ from the frozen ones."""
    for folder in ("held-out", "rulings"):
        listed = {}
        for row in (HERE / f"{folder}.sha256").read_text().splitlines():
            digest, name = row.split("  ")
            listed[name] = digest
        actual = {
            str(path.relative_to(HERE)): sha256(path.read_bytes()).hexdigest()
            for path in (HERE / folder).rglob("*")
            if path.is_file()
        }
        if actual != listed:
            raise SystemExit(f"The files in {folder} differ from the frozen ones")


def load(folder):
    return [json.loads(path.read_text()) for path in sorted(folder.glob("*.json"))]


def check(labels, results):
    if {label["split"] for label in labels} != {results["split"]}:
        raise ValueError("Results and labels are from different sets")
    unknown = results["projects"].keys() - {label["id"] for label in labels}
    if unknown:
        raise ValueError(f"Unknown projects: {sorted(unknown)}")
    for project in results["projects"].values():
        for item in project["items"]:
            if (
                item.keys() != FIELDS
                or item["kind"] not in KINDS
                or set(item["classes"]) - CLASSES
                or bool(item["classes"]) != (item["kind"] == "cryptography")
                or item["purpose"] not in PURPOSES | {None}
                or set(item["recommendations"]) - ADVICE
            ):
                raise ValueError(f"Not a valid item: {item}")


def placed(label, item):
    if label.get("whole_file") and item["line"] in (None, 1):
        return True
    return item["line"] in label["lines"]


def same_class(label, item):
    given = set(item["classes"])
    accepted = label.get("unknown_accepted") and given == {"unknown"}
    return given == set(label["classes"]) or bool(accepted)


def same_purpose(label, item):
    return label["purposes"] is None or item["purpose"] in label["purposes"]


def joined(label, items):
    """Join items that together give both classes of a label, such as RSA and SHA-1."""
    wanted = set(label["classes"])
    parts = [item for item in items if set(item["classes"]) < wanted]
    if len(wanted) < 2 or set().union(*(item["classes"] for item in parts)) != wanted:
        return None, []
    first = min(parts, key=lambda item: not same_purpose(label, item))
    steps = [item["step"] for item in parts if item["step"]]
    return first | {
        "classes": sorted(wanted),
        "recommendations": [r for item in parts for r in item["recommendations"]],
        "step": min(steps, default=None),
    }, parts


def assign(labels, items, spared):
    """Give each label its outcome and item, and the items that no label explains."""
    found, used = {}, set()
    for index, label in enumerate(labels):
        here = [item for item in items if placed(label, item)]
        if here and not any(same_class(label, item) for item in here):
            whole, parts = joined(label, here)
            if whole:
                found[index] = ("found", whole)
                used.update(id(item) for item in parts)
    pairs = [
        (not same_class(label, item), not same_purpose(label, item), index, place)
        for index, label in enumerate(labels)
        for place, item in enumerate(items)
        if placed(label, item)
    ]
    for wrong, _, index, place in sorted(pairs):
        item = items[place]
        if index not in found and id(item) not in used:
            found[index] = ("wrong class" if wrong else "found", item)
            used.add(id(item))
    rest = []
    for item in items:
        near = [label for label in labels if placed(label, item)]
        repeat = any(set(item["classes"]) <= set(label["classes"]) for label in near)
        if id(item) not in used and not repeat:
            rest.append(item)
    for index, label in enumerate(labels):
        if index in found:
            continue
        away = [
            (abs(item["line"] - label["line"]) if item["line"] else 0, place)
            for place, item in enumerate(rest)
            if same_class(label, item) and item["line"] not in spared
        ]
        if away and min(away)[0] <= NEAR:
            found[index] = ("wrong line", rest.pop(min(away)[1]))
        else:
            found[index] = ("missed", None)
    return [found[index] for index in range(len(labels))], rest


def covered(path, skipped):
    """Tell whether a file, or a folder that holds it, is listed as skipped."""
    names = {path, *(str(parent) for parent in PurePosixPath(path).parents)}
    return bool((names - {"."}) & skipped)


def unread(expect, labels):
    """Tell whether a file has nothing to find but must not pass as clean."""
    return expect["expect"] == "skipped or found" and not labels


def advised(label, item):
    """Accept the right replacement, and a classical step first if it is outdated."""
    given, wanted = set(item["recommendations"]), set(label["recommendations"])
    allowed = wanted | ({"classical"} if "outdated" in label["classes"] else set())
    return bool(given & wanted) and given <= allowed


def reason(label, item, inside):
    """Say what a false alarm really was."""
    if inside:
        return f"in a file to skip, {inside}"
    for row in label["negatives"]:
        if (row["file"], row["line"]) == (item["file"], item["line"]):
            return row["kind"]
    for row in label["items"]:
        if row["file"] == item["file"] and placed(row, item):
            other = {"cryptography": "second item with another class"}
            return other.get(row["kind"], row["kind"])
    return "other line"


def score(labels, results):
    check(labels, results)
    outcomes = defaultdict(Counter)
    confused, alarms, raised = Counter(), Counter(), Counter()
    count, tags, skips = Counter(), defaultdict(Counter), defaultdict(Counter)
    details = {name: Counter() for name in ("purpose", "recommendation", "order")}
    lists = defaultdict(list)
    for label in labels:
        name = label["id"]
        result = results["projects"].get(name)
        if result is None:
            lists["projects without result"].append(name)
            result = {"items": [], "skipped": []}
        skipped = {entry["path"] for entry in result["skipped"]}
        expected = {row["path"]: row for row in label["skipped"]}
        ignored = {(row["file"], row["line"]) for row in label["unscored"]}
        files = defaultdict(list)
        for item in result["items"]:
            if (item["file"], item["line"]) in ignored:
                count["items on unscored lines"] += 1
            else:
                files[item["file"]].append(item)
        for row in label["items"]:
            files.setdefault(row["file"], [])

        for file, items in sorted(files.items()):
            holder = next((p for p in expected if covered(file, {p})), None)
            expect = expected.get(holder, {"expect": None, "reason": None})
            if expect["expect"] == "unscored":
                count["items in unscored files"] += len(items)
                continue
            listed = covered(file, skipped)
            if expect["expect"] == "skipped or found" and listed:
                count["labels in skipped files"] += sum(
                    row["file"] == file and row["kind"] == "cryptography"
                    for row in label["items"]
                )
                continue
            known = [row for row in label["items"] if row["file"] == file]
            if listed and known and expect["expect"] is None:
                lists["wrongly skipped"].append(f"{name}: {file}")
            wanted = [row for row in known if row["kind"] == "cryptography"]
            given = [item for item in items if item["kind"] == "cryptography"]
            spared = {n["line"] for n in label["negatives"] if n["file"] == file}
            assigned, rest = assign(wanted, given, spared)
            count["raised"] += len(given)
            for row, (outcome, item) in zip(wanted, assigned, strict=True):
                group = "+".join(row["classes"])
                place = f"{name}: {file}:{row['line']} {row['algorithm'] or '-'}"
                outcomes[row["language"], group][outcome] += 1
                for tag in [*row["tags"], *(["test code"] if row["test"] else [])]:
                    tags[tag]["of"] += 1
                    tags[tag]["found"] += outcome == "found"
                if outcome != "found":
                    lists[outcome].append(place)
                if outcome == "wrong class":
                    confused[f"{group} -> {'+'.join(sorted(item['classes']))}"] += 1
                if item is None:
                    continue
                count["seen"] += 1
                count["test flag right"] += item["test"] == row["test"]
                if outcome != "found":
                    continue
                if set(item["classes"]) != set(row["classes"]):
                    count["unknown accepted"] += 1
                    continue
                if row["purposes"]:
                    right = same_purpose(row, item)
                    details["purpose"].update(of=1, right=int(right))
                    if not right:
                        lists["wrong purpose"].append(f"{place}: {item['purpose']}")
                if row["recommendations"]:
                    right = advised(row, item)
                    empty = not item["recommendations"]
                    details["recommendation"].update(
                        of=1, right=int(right), missing=int(empty)
                    )
                    if not right:
                        given = ", ".join(item["recommendations"]) or "none"
                        lists["wrong recommendation"].append(f"{place}: {given}")
                if row["step"]:
                    right = item["step"] == row["step"]
                    details["order"].update(of=1, right=int(right))
                    if not right:
                        lists["wrong order"].append(f"{place}: {item['step']}")
            for item in rest:
                if unread(expect, known) and item["classes"] == ["unknown"]:
                    continue
                inside = expect["reason"] if expect["expect"] == "skipped" else None
                why = reason(label, item, inside)
                alarms[why] += 1
                lists["false alarms"].append(f"{name}: {file}:{item['line']} {why}")
            for kind in ("inventory", "hint"):
                rows = [row for row in known if row["kind"] == kind]
                count[f"{kind} labels"] += len(rows)
                count[f"{kind} listed"] += sum(
                    any(item["kind"] == kind and placed(row, item) for item in items)
                    for row in rows
                )
        for row in label["negatives"]:
            raised[row["kind"], "of"] += 1
            raised[row["kind"], "raised"] += any(
                item["kind"] == "cryptography" and item["line"] == row["line"]
                for item in files.get(row["file"], ())
            )
        for path, row in expected.items():
            if row["expect"] == "unscored":
                continue
            fine = covered(path, skipped)
            inside = [
                item
                for item in label["items"]
                if item["file"] == path and item["kind"] == "cryptography"
            ]
            if not fine and row["expect"] == "skipped or found":
                given = [i for i in files[path] if i["kind"] == "cryptography"]
                if unread(row, inside):
                    fine = any(item["classes"] == ["unknown"] for item in given)
                else:
                    fine = all(o == "found" for o, _ in assign(inside, given, ())[0])
            skips[row["reason"]].update(of=1, reported=int(fine))
            if not fine:
                lists["skipped in silence"].append(f"{name}: {path[:80]}")

    total = sum(outcomes.values(), Counter())
    whole = total.total()
    false = alarms.total()
    return {
        "scorer": SCORER,
        "split": results["split"],
        "scanner": results["scanner"],
        "items": {name: ratio(total[name], whole) for name in OUTCOMES},
        "false alarms": ratio(false, count["raised"]),
        "by language and class": [
            {"language": language, "class": group, "of": row.total()}
            | {name: row[name] for name in OUTCOMES}
            for (language, group), row in sorted(outcomes.items())
        ],
        "wrong classes": dict(confused),
        "answered unknown where that is accepted": count["unknown accepted"],
        "purpose": ratio(details["purpose"]["right"], details["purpose"]["of"]),
        "recommendation": ratio(
            details["recommendation"]["right"], details["recommendation"]["of"]
        ),
        "recommendation missing": details["recommendation"]["missing"],
        "order": ratio(details["order"]["right"], details["order"]["of"]),
        "test code marked": ratio(count["test flag right"], count["seen"]),
        "false alarms by kind": dict(alarms),
        "look-alikes raised": {
            kind: ratio(raised[kind, "raised"], raised[kind, "of"])
            for kind in sorted({kind for kind, _ in raised})
        },
        "by feature": {
            tag: ratio(row["found"], row["of"]) for tag, row in sorted(tags.items())
        },
        "skipped files reported": ratio(
            sum(row["reported"] for row in skips.values()),
            sum(row["of"] for row in skips.values()),
        ),
        "skipped files by reason": {
            why: ratio(row["reported"], row["of"]) for why, row in sorted(skips.items())
        },
        "inventory listed": ratio(count["inventory listed"], count["inventory labels"]),
        "hints listed": ratio(count["hint listed"], count["hint labels"]),
        "not scored": {
            name: count[name]
            for name in (
                "items on unscored lines",
                "items in unscored files",
                "labels in skipped files",
            )
        },
        "lists": dict(lists),
    }


def ruled(labels, rulings, results):
    """Keep only results for lines and files that were labeled later."""
    kept = {}
    first = {label["id"]: label["items"] for label in labels}
    for ruling in rulings:
        name = ruling["id"]
        if name not in results["projects"]:
            continue
        files = {row["path"] for row in ruling["skipped"]}
        lines = {(row["file"], row["line"]) for row in ruling["negatives"]}
        for row in ruling["items"]:
            lines.update((row["file"], line) for line in row["lines"])
        given = results["projects"][name]
        items = []
        for item in given["items"]:
            known = any(
                row["file"] == item["file"]
                and row["kind"] == item["kind"] == "cryptography"
                and placed(row, item)
                and same_class(row, item)
                for row in first[name]
            )
            here = (item["file"], item["line"]) in lines and not known
            if here or covered(item["file"], files):
                items.append(item)
        kept[name] = {"items": items, "skipped": given["skipped"]}
    return results | {"projects": kept}


def explained(rulings, report):
    """List mistakes on frozen labels that a later ruling calls right."""
    found = []
    for ruling in rulings:
        for row in ruling["changed"]:
            place = f"{ruling['id']}: {row['file']}:{row['line']} "
            for name in (*OUTCOMES[1:], "false alarms"):
                for entry in report["lists"].get(name, ()):
                    if entry.startswith(place):
                        found.append(f"{name}, {entry}: {row['why']}")
    return found


def complete(split, results):
    """Score the frozen set, and apart from it the lines settled later."""
    labels = load(HERE / split)
    rulings = load(HERE / "rulings" / split)
    report = score(labels, results)
    return {
        "frozen labels": report,
        "later rulings": score(rulings, ruled(labels, rulings, results)),
        "mistakes that later rulings explain": explained(rulings, report),
    }


def shown(value):
    text = f"{value['count']}/{value['of']}"
    if value["value"] is None:
        return text + " undefined"
    text += f" {value['value']:.1%}"
    if "interval" in value:
        low, high = value["interval"]
        text += f" (95% interval {low:.1%} to {high:.1%})"
    return text


def printed(report):
    rows = [f"Scan evaluation, {report['split']} set, scorer {report['scorer']}"]
    rows += [f"Scanner: {report['scanner']}", ""]
    rows += [f"{name}: {shown(value)}" for name, value in report["items"].items()]
    rows += ["", "language, class: found, wrong class, wrong line, missed, of"]
    for row in report["by language and class"]:
        counts = ", ".join(str(row[name]) for name in (*OUTCOMES, "of"))
        rows.append(f"  {row['language']}, {row['class']}: {counts}")
    rows.append("")
    for name, value in report.items():
        if name in ("items", "by language and class", "lists"):
            continue
        if isinstance(value, dict) and "of" in value:
            rows.append(f"{name}: {shown(value)}")
        elif isinstance(value, dict):
            rows.append(f"{name}:")
            for key, one in value.items():
                rows.append(f"  {key}: {shown(one) if isinstance(one, dict) else one}")
        elif isinstance(value, int) and name != "scorer":
            rows.append(f"{name}: {value}")
    for name, entries in report["lists"].items():
        rows += ["", f"{name} ({len(entries)}):", *(f"  {entry}" for entry in entries)]
    rows += ["", "The same model wrote the code and the labels, no person checked"]
    rows += ["the labels, and all code is fictional."]
    return "\n".join(rows)


def main():
    parser = argparse.ArgumentParser(description="Score a scan of one set")
    parser.add_argument("set", choices=("development", "held-out"))
    parser.add_argument("results", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.set == "held-out":
        frozen()
    results = json.loads(args.results.read_text())
    report = complete(args.set, results)
    if args.json:
        print(json.dumps(report, indent=1))
        return
    print(printed(report["frozen labels"]))
    print("\n\nOnly the lines settled by later rulings, not part of the above\n")
    print(printed(report["later rulings"]))
    print("\nMistakes above that later rulings explain:")
    print("\n".join(report["mistakes that later rulings explain"]) or "none")


if __name__ == "__main__":
    main()
