"""Write the report of a code scan for people, for the terminal and for findings."""

import json

from .crypto_catalog import OUTDATED, POST_QUANTUM, UNKNOWN, VULNERABLE
from .findings_export import escape
from .guidance import many

CLASS_TEXT = {
    "quantum-vulnerable": "could be broken by a large quantum computer",
    "outdated": "weak today",
    "post-quantum": "names a post-quantum algorithm",
    "unknown": "algorithm not visible",
}
REASON_TEXT = {
    "dependency-folder": "in dependency folders",
    "version-control": "in version control folders",
    "cache-folder": "in cache folders",
    "private-records": "in BlackScope's own records",
    "generated": "written by a program",
    "minified": "minified",
    "unsupported-language": "in a language that is not supported",
    "unsupported-key-store": "key stores that cannot be read",
    "not-code-or-settings": "neither code nor known settings",
    "symbolic-link": "links, which are not followed",
    "special-file": "special files",
    "too-large": "larger than 1 MiB",
    "unreadable": "could not be read",
    "changed-during-scan": "changed during the scan",
    "broken-syntax": "with broken syntax",
    "nested-too-deeply": "nested too deeply",
    "too-complex": "too complex to read within the limits",
    "examination-failed": "on which BlackScope itself failed",
    "binary": "binary content",
    "too-deep": "in folders that are too deep",
    "file-limit": "after the file limit",
    "time-limit": "after the time limit",
    "result-limit": "after the result limit",
    "submodule": "submodules, which are not downloaded",
    "large-file-pointer": "large files kept elsewhere, not downloaded",
    "unusable-name": "with a name that cannot be used here",
}
HINT_TEXT = {
    "dependency": "a package that can do cryptography is listed",
    "import": "a cryptography library is imported, but no use was seen",
    "loaded-key": "a key is loaded, its type is not visible",
    "library-default": "the result depends on the installed version",
    "openssl-program": "the openssl program is started",
    "unused-name": "the name is there, but no use was seen",
}
EXPECTED = ("version-control", "cache-folder", "not-code-or-settings")
UNREAD = "Not all code and settings were read, so more places may exist."
MAX_FINDINGS = 5000
MAX_BYTES = 4_500_000
FINDINGS_SCHEMA = "blackscope-findings/1"


def where(item):
    return f"{item['path']}:{item['line']}"


def found(report):
    """The counts in words. Only the first two classes are findings."""
    classes = report["summary"]["classes"]
    names = (VULNERABLE, "quantum-vulnerable"), (OUTDATED, "outdated")
    text = ", ".join(f"{classes[k]} {name}" for k, name in names if classes[k])
    text = text or "nothing quantum-vulnerable or outdated"
    names = (UNKNOWN, "to find out first"), (POST_QUANTUM, "with a post-quantum name")
    also = ", ".join(f"{classes[k]} {name}" for k, name in names if classes[k])
    return f"{text}. Also {also}" if also else text


def not_examined(report):
    """Reasons that matter first. Pictures and similar files come last."""
    counts = report["skipped"]["counts"]
    order = sorted(counts, key=lambda name: (name in EXPECTED, -counts[name], name))
    return [f"{counts[name]} {REASON_TEXT[name]}" for name in order if counts[name]]


def coverage(report):
    files = report["summary"]["files"]
    partly = files["partly_examined"]
    text = f"Examined {files['examined']} of {many(files['found'], 'file')}"
    return text + (f", and {partly} only in part." if partly else ".")


def subject(report):
    source = report["source"] or {}
    text = source.get("repository") or report["directory"]
    if not source.get("commit"):
        return text
    between = " at commit" if source["repository"] else ", a checkout of commit"
    return f"{text}{between} {source['commit'][:12]}"


def rank(number, report):
    """What the place of a step in the list means. The fix brief has the same numbers."""
    steps = report["recommendations"]
    order = steps[number - 1]["order"]
    if order == 5:
        return "Not ranked. Do it when it helps you with another step."
    equal = [n for n, e in enumerate(steps, 1) if e["order"] == order and n != number]
    if not equal:
        return None
    named = " and ".join(
        filter(None, [", ".join(map(str, equal[:-1])), str(equal[-1])])
    )
    word = "step" if len(equal) == 1 else "steps"
    return f"Equal rank with {word} {named}. The order among them says nothing."


def terminal(report, *, places=2):
    """The short summary. From the scanned code it holds file names only."""
    items = {item["id"]: item for item in report["items"]}
    summary = report["summary"]
    yield f"{report['record_id']}  code scan of {subject(report)}", "bold"
    yield coverage(report)
    yield f"Found: {found(report)}."
    if summary["in_test_code"]:
        yield f"  {summary['in_test_code']} of all these in test code"
    if summary["hints"]:
        yield f"  {many(summary['hints'], 'hint')}, not counted, listed in the report"
    if not report["complete"]:
        yield UNREAD, "yellow"
    if report["recommendations"]:
        yield ""
        yield "What to do, in this order:", "bold"
    for number, entry in enumerate(report["recommendations"], 1):
        yield f"  {number}. {entry['title']}"
        named = [where(items[key]) for key in entry["items"] if key in items]
        named = list(dict.fromkeys(named))
        rest = len(named) - places
        more = f" and {many(rest, 'more place')}" if rest > 0 else ""
        yield f"     {', '.join(named[:places])}{more}"
    skipped = not_examined(report)
    if skipped:
        yield ""
        yield "Not examined:", "bold"
        yield from (f"  {line}" for line in skipped)
    if report["general"]:
        yield ""
        yield "Other weaknesses:", "bold"
        yield from (f"  {line}" for line in report["general"]["text"])


def closing(report):
    yield ""
    if report["general"] is None:
        yield "Only the use of cryptography was looked at, not other weaknesses."
    yield "Nothing found does not mean that nothing is there."


def _bullets(values):
    return "".join(f"- {escape(value)}\n" for value in values)


def _entry(item):
    size = item["parameters"].get("key_bits")
    named = item["algorithm"] + (f" with {size} bits" if size else "")
    curve = item["parameters"].get("curve")
    named += f" on {curve}" if curve else ""
    hashed = item["parameters"].get("signature_hash")
    named += f" and {hashed}" if hashed else ""
    note = f" {item['note']}" if item["note"] else ""
    return (
        f"- {escape(item['path'])}, line {item['line']}, column {item['column']}: "
        f"**{escape(named)}**, {', '.join(item['classes'])}, purpose {item['purpose']}. "
        f"Found as {escape(item['api'])}.{escape(note)} ({item['id']})\n"
    )


def _recommendation(number, report, items):
    entry, equal = report["recommendations"][number - 1], rank(number, report)
    text = f"\n### Step {number}: {escape(entry['title'])}\n\n"
    text += f"{equal}\n\n" if equal else ""
    for label, name in (
        ("Found", "found"),
        ("Why it matters", "why"),
        ("Change to", "replacement"),
        ("Start with", "first_step"),
        ("How to check the change", "check"),
    ):
        if entry.get(name):
            text += f"**{label}:** {escape(entry[name])}\n\n"
    for label, name in (
        ("What else must change", "also_change"),
        ("Do not", "avoid"),
        ("Library support", "libraries"),
    ):
        if entry.get(name):
            text += f"**{label}:**\n\n{_bullets(entry[name])}\n"
    places = [
        f"{items[key]['path']}, line {items[key]['line']}: {items[key]['algorithm']}"
        for key in entry["items"]
        if key in items
    ]
    text += f"**Places:** {many(len(places), 'use')}\n\n{_bullets(places)}"
    if entry["sources"]:
        text += f"\nSources: {', '.join(entry['sources'])}, listed at the end.\n"
    return text


def markdown(report):
    items = {item["id"]: item for item in report["items"]}
    main = [item for item in report["items"] if not item["test_code"]]
    tests = [item for item in report["items"] if item["test_code"]]
    steps, skipped = report["recommendations"], report["skipped"]
    first = (
        steps[0]["title"]
        if steps
        else "No recommendation."
        if report["items"]
        else "Nothing was found that needs a decision."
    )
    limit = "" if report["complete"] else f" {UNREAD}"
    text = f"""# BlackScope · Private code scan

Record {report["record_id"]}, {report["date"]}

Private. This report says where weak cryptography is.

## Summary

**Scanned:** {escape(subject(report))}

**Found:** {found(report)}. {report["summary"]["in_test_code"]} in test code.

**First:** {escape(first)}

**Coverage:** {coverage(report)}{limit}

## What to do, in order
"""
    if steps:
        text += "\nOutdated cryptography comes first, then what protects secrets, then signatures.\n"
    else:
        text += "\nNo recommendation.\n"
    text += "".join(_recommendation(n, report, items) for n in range(1, len(steps) + 1))
    if report["general"]:
        text += "\n## Other weaknesses\n\n" + _bullets(report["general"]["text"])
    text += "\n## Every result\n\n" + ("".join(map(_entry, main)) or "None.\n")
    if tests:
        text += "\n## Results in test code\n\n" + "".join(map(_entry, tests))
    text += "\n## Inventory\n\nAll cryptography that was seen, also what needs no change.\n\n"
    for row in report["inventory"]:
        kind = ", ".join(row["classes"]) or "not a finding"
        text += f"- {escape(row['algorithm'])}: {many(row['uses'], 'use')}, {kind}\n"
    if not report["inventory"]:
        text += "None.\n"
    if report["hints"]:
        text += "\n## Hints\n\nWorth a look, but not results, because no use or no algorithm was visible.\n\n"
        for hint in report["hints"]:
            why = hint["note"] or HINT_TEXT[hint["kind"]]
            text += f"- {escape(hint['path'])}, line {hint['line']}: {escape(hint['name'])}, {escape(why)}\n"
    text += "\n## Not examined, or only in part\n\n"
    text += _bullets(not_examined(report)) or "No file was skipped.\n"
    listed = [e for e in skipped["entries"] if e["reason"] not in EXPECTED]
    if listed:
        text += "\n"
        for entry in listed:
            count = f", {many(entry['files'], 'file')}" if entry["files"] != 1 else ""
            text += (
                f"- {escape(entry['path'])}: {REASON_TEXT[entry['reason']]}{count}\n"
            )
    if skipped["not_listed"]:
        text += f"- {skipped['not_listed']} more are counted but not listed\n"
    text += "\n## Limits\n\n" + _bullets(report["limits"])
    if report["sources"]:
        text += "\n## Sources\n\n"
        for source in report["sources"]:
            text += f"- {source['id']}: {escape(source['title'])}, {source['url']}, checked {source['checked']}\n"
    return text


def severity(item):
    """A rough order for the findings list. Not a rating of the risk."""
    if item["test_code"] or item["classes"] == [UNKNOWN]:
        return "informational"
    if OUTDATED in item["classes"] or item["purpose"] != "signature":
        return "medium"
    return "low"


def findings(report):
    """The file that `blackscope findings import` accepts, and how many were left out.

    The identity of a finding must not depend on its line, so that a later scan of
    changed code is matched. The line is evidence.
    """
    steps = {entry["id"]: entry for entry in report["recommendations"]}
    chosen = [
        item
        for item in report["items"]
        if item["recommendations"]
        or {VULNERABLE, OUTDATED, UNKNOWN} & set(item["classes"])
    ]
    seen, result, size = {}, [], 0
    for item in chosen:
        name = f"{item['algorithm']} in {item['api']}"
        same = item["path"], name
        seen[same] = seen.get(same, 0) + 1
        advice = [steps[key] for key in item["recommendations"] if key in steps]
        path = item["path"]
        meaning = " and ".join(CLASS_TEXT[name] for name in item["classes"])
        bits = item["parameters"].get("key_bits")
        curve = item["parameters"].get("curve")
        details = f" Key size: {bits} bits." if bits else ""
        details += f" Curve: {curve}." if curve else ""
        details += f" {item['note']}" if item["note"] else ""
        entry = {
            "source_id": f"{path} / {name} / {seen[same]}",
            "title": f"{item['algorithm']}: {meaning}",
            "category": f"Cryptography {item['algorithm']}",
            "component": path,
            "severity": severity(item),
            "description": (
                f"{name}, purpose {item['purpose']}"
                f"{', in test code' if item['test_code'] else ''}. "
                f"Observed by a code scan, not a confirmed vulnerability.{details}"
            ),
            "evidence": [
                {
                    "reference": f"{path}:{item['line']}:{item['column']}",
                    "kind": "source location",
                }
            ],
            "remediation": "\n".join(
                f"{a['title']}. {a['replacement']}" for a in advice
            ),
        }
        size += len(json.dumps(entry)) + 400
        if len(result) == MAX_FINDINGS or size > MAX_BYTES:
            break
        result.append(entry)
    document = {
        "schema": FINDINGS_SCHEMA,
        "source": {
            "name": "BlackScope code scan",
            "version": report["tool"]["version"],
            "prepared": report["date"][:10],
        },
        "findings": result,
    }
    return document, len(chosen) - len(result)
