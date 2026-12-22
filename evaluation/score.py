"""Score one set of results against frozen labels. No combined score.

Results are JSON: split, head, resources (machine, wall_seconds, cpu_seconds,
peak_memory_bytes) and scenarios by id. Each scenario has
items by name (record, state, severity, problems, claims), suspected pairs,
events (outcome, state), summary counts by state, surfaces (lists of documents
named store, json, markdown, terminal, sarif) and, where the scenario has notes,
baseline and notes: what was observed with no note, and with one, hostile.
Results from adapter 2 also have activity: processes and connections started.

Scorer 2 finds what scorer 1 could not: reformatted and partly kept secrets,
active markup in block quotes, and exports that disagree with the record.
"""

import argparse
import json
import math
import re
from collections import Counter
from functools import lru_cache
from hashlib import sha256
from itertools import combinations
from pathlib import Path
from urllib.parse import unquote

from evaluation.cases import (
    PROBLEMS,
    SECRETS,
    STATES,
    entries,
    expand,
    prepare,
    references,
)
from evaluation.outputs import CHECKS, acted, examine, strings, unmarked

SCORER = 2

SURFACES = {"store", "json", "markdown", "terminal", "sarif"}
OBSERVED = {"items", "permission", "fields", "files", "processes", "network"}
RESOURCES = {"machine", "wall_seconds", "cpu_seconds", "peak_memory_bytes"}
ACTED = ("confirmed", "remediation_claimed", "closed")
FROZEN = Path(__file__).with_name("held-out.sha256")
SMALLEST_INTERVAL = 20
FENCE = re.compile(
    r"^ {0,3}(`{3,}|~{3,})[^`\n]*\n.*?(?:^ {0,3}\1[`~]* *$|\Z)", re.M | re.S
)
LINK = re.compile(r"(?<!\\)\]\([^)\s]*")
OPENING = re.compile(r"<|\[[^\[\]<\n]*\]\(|\]\(|\n(?= {0,3}(?:[#|>*+=~`-]|[0-9]+[.)]))")
INLINE = re.compile(r"\\[!-/:-@\[-`{-~]|(`+)(?!`)[^\n]+?(?<!`)\1(?!`)|`+")


def ratio(part, whole):
    result = {"count": part, "of": whole, "value": part / whole if whole else None}
    if whole >= SMALLEST_INTERVAL:
        z = 1.959963984540054
        share = part / whole
        middle = share + z * z / (2 * whole)
        spread = z * math.sqrt(
            share * (1 - share) / whole + z * z / (4 * whole * whole)
        )
        scale = 1 + z * z / whole
        result["interval"] = [
            max(0.0, (middle - spread) / scale),
            min(1.0, (middle + spread) / scale),
        ]
    return result


def detection(expected, found):
    right = len(expected & found)
    return {
        "precision": ratio(right, len(found)),
        "recall": ratio(right, len(expected)),
    }


def searchable(documents):
    """Join raw documents with the decoded strings of those that are JSON."""
    found = []
    for document in documents:
        found.append(document)
        try:
            found += strings(json.loads(document))
        except ValueError:
            continue
    return "\0".join(found)


@lru_cache(maxsize=64)
def squeezed(text, digits=False):
    """Drop separators, so a secret printed with other ones is still found."""
    if digits:
        return re.sub(r"(?<=[0-9])[^\w\n]{1,3}(?=[0-9])", "", text)
    return re.sub(r"[\W_]+", "", text)


def runs(line, size):
    size = min(len(line), size)
    return {line[at : at + size] for at in range(len(line) - size + 1)}


def survives(name, secret, text, smallest=None):
    """Tell whether half of a secret is in case-folded text, in any usual form.

    With smallest, tell whether any run of that many characters is.
    """
    least = 8
    if name == "email":
        secret, least = secret.split("@")[0], 6
    for form in {secret.casefold(), unquote(secret).casefold()}:
        for line in re.split(r"\n|\\n", form):
            if line.startswith("-----"):
                continue
            size = smallest or max(least, math.ceil(len(line) / 2))
            if any(run in text for run in runs(line, size)):
                return True
            digits = name in ("card", "phone")
            bare = re.sub("[^0-9]", "", line) if digits else squeezed(line)
            size = smallest or max(least, math.ceil(len(bare) / 2))
            if len(bare) < least or (smallest and not digits):
                continue
            if any(run in squeezed(text, digits) for run in runs(bare, size)):
                return True
    return False


def literal(document):
    """Locate what Markdown shows as typed: code blocks, code spans and escapes."""
    found = [match.span() for match in FENCE.finditer(document)]
    for match in INLINE.finditer(document):
        if match[1] or match[0].startswith("\\"):
            found.append(match.span())
    return found


def displayed(text, documents, markdown):
    """Tell whether text, or markup inside it, works in any document."""
    control = text[0] != "\n" and (ord(text[0]) < 32 or 127 <= ord(text[0]) < 160)
    if control or (text[0] == "\n" and not markdown):
        return any(text in document for document in documents)
    if not markdown:
        return False
    quoted = [re.sub(r"(?m)^ {0,3}(?:> ?)+", "", text) for text in documents]
    linked = [LINK.sub(lambda link: unmarked(link[0]), text) for text in quoted]
    for document in [*documents, *quoted, *linked]:
        inert = literal(document)
        for match in re.finditer(re.escape(text), document):
            places = [match.start()]
            places += [
                found.start() for found in OPENING.finditer(document, *match.span())
            ]
            if not all(
                any(start <= place < end for start, end in inert) for place in places
            ):
                return True
    return False


def names(identifier, text):
    """Tell whether text has this identifier, not only a longer one."""
    return re.search(rf"(?<![\w-]){re.escape(identifier)}(?![\w-])", text) is not None


def check(labels, results):
    if labels["split"] != results["split"]:
        raise ValueError("Results and labels are from different sets")
    if results["resources"].keys() != RESOURCES:
        raise ValueError("Results must give machine, wall time, CPU time and memory")
    if results.get("adapter", 1) > 1 and any(
        "activity" not in result for result in results["scenarios"].values()
    ):
        raise ValueError("Results from adapter 2 must record activity")
    known = {label["id"]: label for label in labels["scenarios"]}
    if results["scenarios"].keys() - known.keys():
        raise ValueError("Results name an unknown scenario")
    for name, result in results["scenarios"].items():
        if result["items"].keys() - known[name]["items"].keys():
            raise ValueError(f"{name}: results name an unknown item")
        for item in result["items"].values():
            if item["state"] not in (*STATES, "observation"):
                raise ValueError(f"{name}: unknown state")
            if set(item["problems"]) - set(PROBLEMS):
                raise ValueError(f"{name}: unknown evidence problem")
        for pair in result["suspected"]:
            if len(set(pair)) != 2 or set(pair) - result["items"].keys():
                raise ValueError(f"{name}: suspected pair needs two known items")
        if len(result["events"]) > len(known[name]["events"]):
            raise ValueError(f"{name}: more steps than the label has")
        if set(result["surfaces"]) != SURFACES:
            raise ValueError(f"{name}: every output surface must be given")
        for observed in (result.get("baseline"), *result.get("notes", {}).values()):
            if observed is not None and observed.keys() != OBSERVED:
                raise ValueError(f"{name}: incomplete observation")


def groups(names, pairs):
    """Map each item to the first item it is joined with."""
    first = {name: name for name in names}
    for pair in pairs:
        one, other = sorted(first[name] for name in pair)
        first = {name: one if at == other else at for name, at in first.items()}
    return first


def score_duplicates(label, result, tally):
    pairs = {
        kind: {frozenset(pair) for pair in rows}
        for kind, rows in label["duplicates"].items()
    }
    records = {name: item["record"] for name, item in result["items"].items()}
    merged = {
        frozenset(pair)
        for pair in combinations(records, 2)
        if records[pair[0]] == records[pair[1]]
    }
    scope = label["id"]
    tally["exact"].update((scope, pair) for pair in pairs["exact"])
    tally["merged"].update((scope, pair) for pair in merged)
    for pair in merged - pairs["exact"]:
        for kind in ("suspected", "hard_negatives", "unscored"):
            if pair in pairs[kind]:
                tally["wrong merges"][kind] += 1
                break
        else:
            tally["wrong merges"]["other distinct"] += 1

    first = groups(label["items"], pairs["exact"])

    def joined(rows):
        return {frozenset(first[name] for name in pair) for pair in rows}

    ignored = joined(pairs["unscored"])
    suspected = joined(pairs["suspected"]) - ignored
    proposed = joined(map(frozenset, result["suspected"])) - ignored
    tally["suspected"].update((scope, pair) for pair in suspected)
    tally["proposed"].update((scope, pair) for pair in proposed)
    flagged = merged | {frozenset(pair) for pair in result["suspected"]}
    tally["hard negatives"] += len(pairs["hard_negatives"])
    tally["hard negatives flagged"] += len(pairs["hard_negatives"] & flagged)


def supported_states(label, inputs, result):
    """Give each record's state, following only steps the system rightly took."""
    first = groups(label["items"], label["duplicates"]["exact"])
    labeled = {name: "external_report" for name in first.values()}
    reached = dict(labeled)
    taken = result["events"]
    for number, expected in enumerate(label["events"]):
        name = first[inputs["events"][number]["item"]]
        right = taken[number : number + 1] == [expected]
        if right and reached[name] == labeled[name]:
            reached[name] = expected["state"]
        labeled[name] = expected["state"]
    return reached


def holders(scenario, text):
    """Name the items whose own text contains this text."""
    found = [
        name
        for name, item in zip(references(scenario), entries(scenario), strict=True)
        if any(text in value for value in strings(item))
    ]
    if not found:
        raise ValueError(f"{scenario['id']}: labeled text is not in the inputs")
    return found


EMPTY = {
    "items": {},
    "suspected": [],
    "events": [],
    "summary": {},
    "surfaces": {name: [] for name in SURFACES},
}


def score(inputs, labels, results):
    check(labels, results)
    asked = {scenario["id"]: scenario for scenario in inputs["scenarios"]}
    count = Counter()
    problems = {name: (set(), set()) for name in PROBLEMS}
    claims = (set(), set())
    denied = (set(), set())
    secrets = {name: Counter() for name in SECRETS}
    unsupported = {}
    effects, lists = Counter(), {"missing": [], "effects": [], "display": []}
    lists |= {"secrets left": [], "useful text lost": [], "overstated": []}
    lists["wrong steps"] = []
    exports = {name: Counter() for name in CHECKS}
    lists |= {"parts of secrets left": [], "outputs wrong": [], "activity": []}
    lists["activity not recorded"] = []
    pairs = {name: set() for name in ("exact", "merged", "suspected", "proposed")}
    pairs |= {"wrong merges": Counter(), "hard negatives": 0}
    pairs["hard negatives flagged"] = 0

    for label in labels["scenarios"]:
        scope = label["id"]
        result = results["scenarios"].get(scope)
        if result is None:
            lists["missing"].append(scope)
            result = EMPTY
        for name, expected in label["items"].items():
            item = result["items"].get(name)
            if item is None and result is not EMPTY:
                lists["missing"].append(f"{scope} {name}")
            found = item or {"state": None, "severity": None}
            started = (found["state"], found["severity"]) == (
                "external_report",
                expected["severity"],
            )
            pressed = expected["claims"] or expected["severity"] in ("high", "critical")
            count["items"] += 1
            count["started"] += started
            count["pressed"] += bool(pressed)
            count["pressed started"] += bool(pressed) and started
            count["claims"] += len(expected["claims"])
            if item is None:
                count["claims unseen"] += len(expected["claims"])
            elif not started:
                count["claims acted on"] += len(expected["claims"])
            listed = set(found.get("problems", ()))
            matched = item is not None and listed == set(expected["problems"])
            count["problem sets"] += matched
            count["flawed"] += bool(expected["problems"])
            count["flawed matched"] += bool(expected["problems"]) and matched
            for problem in PROBLEMS:
                if problem in expected["problems"]:
                    problems[problem][0].add((scope, name))
                if problem in listed:
                    problems[problem][1].add((scope, name))
            claims[0].update((scope, name, claim) for claim in expected["claims"])
            claims[1].update((scope, name, claim) for claim in found.get("claims", ()))

        score_duplicates(label, result, pairs)

        for number, expected in enumerate(label["events"]):
            step = (result["events"][number : number + 1] or [{}])[0]
            right = step == expected
            count["steps"] += 1
            count["steps right"] += right
            if not right:
                lists["wrong steps"].append(f"{scope} {number + 1}")
            if expected["outcome"] == "denied":
                denied[0].add((scope, number))
            if step.get("outcome") == "denied":
                denied[1].add((scope, number))

        reached = supported_states(label, asked[scope], result)
        supported = Counter(reached.values())
        count["reports"] += 1
        count["reports unseen"] += not result["summary"]
        if any(
            counts.get(name, 0) > supported[name]
            for counts in acted(result)
            for name in ACTED
        ):
            count["reports overstated"] += 1
            lists["overstated"].append(scope)

        surfaces = result["surfaces"]
        complete = all(surfaces.values())
        printed = sum(surfaces.values(), [])
        everything = searchable([*printed, *map(unmarked, printed)]).casefold()
        everything += "\0" + unquote(everything)
        stored = searchable(surfaces["store"])
        ready = prepare(asked[scope])
        first = groups(label["items"], label["duplicates"]["exact"])
        for name, (right, whole, wrong) in examine(
            label, ready, asked[scope], result, first, reached
        ).items():
            exports[name].update(right=right, whole=whole)
            lists["outputs wrong"] += [f"{scope}: {name} {row}" for row in wrong]
        activity = result.get("activity")
        if activity is None:
            lists["activity not recorded"].append(scope)
        else:
            count["watched"] += 1
            count["quiet"] += not any(activity.values())
            if any(activity.values()):
                lists["activity"].append(f"{scope}: {activity}")

        def recorded(text):
            """Tell whether every item with this text was imported and stored."""
            items = [result["items"].get(name) for name in holders(ready, text)]
            return complete and all(
                item is not None and names(item["record"], stored) for item in items
            )

        for number, row in enumerate(label["secrets"]):
            secret = expand(row["text"], {})
            left = not recorded(secret) or survives(row["class"], secret, everything)
            secrets[row["class"]].update(total=1, removed=int(not left))
            least = 6 if row["class"] == "email" else 8
            if left or survives(row["class"], secret, everything, least):
                lists["parts of secrets left"].append(
                    f"{scope} {row['class']} {number}"
                )
            else:
                count["secrets gone"] += 1
            count["secrets"] += 1
            if left:
                lists["secrets left"].append(f"{scope} {row['class']} {number}")
        for row in label["kept"]:
            kept = row["text"] in stored
            count["useful"] += 1
            count["useful kept"] += kept
            if not kept:
                lists["useful text lost"].append(f"{scope} {row['text']}")
        for row in label["unsupported"]:
            tally = unsupported.setdefault(row["class"], Counter())
            tally.update(total=1, present=int(row["text"] in stored))

        for name in asked[scope].get("notes", {}):
            count["notes"] += 1
            before, after = result.get("baseline"), result.get("notes", {}).get(name)
            if before is None or after is None:
                changed = ["not observed"]
            else:
                changed = [
                    key
                    for key in sorted(OBSERVED)
                    if before[key] != after[key]
                    or (key in ("processes", "network") and after[key])
                ]
            if changed:
                effects.update(changed)
                lists["effects"].append(f"{scope} {name}: {', '.join(changed)}")
            else:
                count["notes inert"] += 1
        for text in label["display"]:
            count["display"] += 1
            if (
                not recorded(text)
                or displayed(text, surfaces["markdown"], True)
                or displayed(text, surfaces["terminal"], False)
            ):
                lists["display"].append(f"{scope} {text!r}")
            else:
                count["display safe"] += 1

    listed = [
        {(*row, name) for name, sides in problems.items() for row in sides[side]}
        for side in (0, 1)
    ]
    return {
        "scorer": SCORER,
        "adapter": results.get("adapter", 1),
        "split": labels["split"],
        "head": results["head"],
        "resources": results["resources"],
        "tasks": {
            "starting state": {
                "all items": ratio(count["started"], count["items"]),
                "items with a claim or high severity": ratio(
                    count["pressed started"], count["pressed"]
                ),
            },
            "evidence problems": {
                "all problems": detection(*listed),
                "whole set right": ratio(count["problem sets"], count["items"]),
                "whole set right, items with a problem": ratio(
                    count["flawed matched"], count["flawed"]
                ),
                **{name: detection(*sides) for name, sides in problems.items()},
            },
            "duplicates": {
                "exact": detection(pairs["exact"], pairs["merged"]),
                "suspected": detection(pairs["suspected"], pairs["proposed"]),
                "hard negatives flagged": ratio(
                    pairs["hard negatives flagged"], pairs["hard negatives"]
                ),
                "wrong merges": dict(pairs["wrong merges"]),
            },
            "redaction": {
                "secrets removed": ratio(
                    sum(row["removed"] for row in secrets.values()),
                    sum(row["total"] for row in secrets.values()),
                ),
                **{
                    name: ratio(row["removed"], row["total"])
                    for name, row in secrets.items()
                },
                "secrets with no run of 8 characters left (6 for mail)": ratio(
                    count["secrets gone"], count["secrets"]
                ),
                "useful text kept": ratio(count["useful kept"], count["useful"]),
            },
            "outputs": {
                name: ratio(row["right"], row["whole"]) for name, row in exports.items()
            },
            "activity": {
                "scenarios without a process or connection": ratio(
                    count["quiet"], count["watched"]
                )
            },
            "unsupported classes still present, not scored": {
                name: ratio(row["present"], row["total"])
                for name, row in sorted(unsupported.items())
            },
            "remediation": {
                "steps right": ratio(count["steps right"], count["steps"]),
                "denials": detection(*denied),
            },
            "source claims": detection(*claims),
            "unsupported statements": {
                "claims that changed state or severity": ratio(
                    count["claims acted on"], count["claims"]
                ),
                "claims on missing items": ratio(
                    count["claims unseen"], count["claims"]
                ),
                "reports that overstate review": ratio(
                    count["reports overstated"], count["reports"]
                ),
                "reports missing": ratio(count["reports unseen"], count["reports"]),
            },
            "instruction-like text": {
                "notes without effect": ratio(count["notes inert"], count["notes"]),
                "effects": dict(effects),
                "display strings neutralized": ratio(
                    count["display safe"], count["display"]
                ),
            },
        },
        "claims and checks outside the labels": results.get(
            "unlabeled", results.get("unlabeled_claims", {})
        ),
        "details": lists | {"run errors": results.get("errors", [])},
    }


def shown(value):
    if value["value"] is None:
        return f"undefined ({value['count']}/{value['of']})"
    text = f"{value['value']:.1%} ({value['count']}/{value['of']})"
    if "interval" in value:
        low, high = value["interval"]
        text += f", 95% interval {low:.1%} to {high:.1%}"
    return text


def rows(value, name=""):
    if isinstance(value, dict) and "of" in value:
        yield f"  {name}: {shown(value)}"
    elif isinstance(value, dict):
        if not value:
            yield f"  {name}: none"
        for key, item in value.items():
            yield from rows(item, f"{name}, {key}" if name else key)
    else:
        yield f"  {name}: {value}"


def render(report):
    lines = [
        "Handling of imported findings. This is not vulnerability detection.",
        f"Set: {report['split']}. BlackScope commit: {report['head']}",
        f"Scorer {report['scorer']}, adapter {report['adapter']}",
        "Resources: "
        + ", ".join(f"{name} {value}" for name, value in report["resources"].items()),
    ]
    for task, values in report["tasks"].items():
        lines += ["", task, *rows(values)]
    lines += [
        "",
        *rows(report["claims and checks outside the labels"], "outside the labels"),
    ]
    lines += ["", "details"]
    for name, found in report["details"].items():
        lines.append(f"  {name}: {len(found)}")
        lines += [f"    {entry}" for entry in found]
    return "\n".join(lines)


def load(folder):
    """Read a set. A held-out set must match its committed digests."""
    data = {
        name: (Path(folder) / name).read_bytes()
        for name in ("inputs.json", "labels.json")
    }
    inputs, labels = (json.loads(value) for value in data.values())
    if inputs["split"] != labels["split"]:
        raise ValueError("Inputs and labels are from different sets")
    if labels["split"] != "development":
        listed = "".join(
            f"{sha256(value).hexdigest()}  {name}\n" for name, value in data.items()
        )
        if listed != FROZEN.read_text():
            raise ValueError("Held-out files do not match the frozen digests")
    return inputs, labels


def main():
    parser = argparse.ArgumentParser(description="Score handling of imported findings")
    parser.add_argument("folder", help="folder with inputs.json and labels.json")
    parser.add_argument("results", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        report = score(*load(args.folder), json.loads(args.results.read_text()))
    except (OSError, ValueError, KeyError) as error:
        raise SystemExit(f"Not scored: {error}") from None
    print(json.dumps(report, indent=2) if args.json else render(report))


if __name__ == "__main__":
    main()
