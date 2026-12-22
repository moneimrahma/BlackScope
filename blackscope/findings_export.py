"""Render private JSON, Markdown and SARIF from one verified record."""

import json
import re
from collections import Counter

from .findings_checks import CHECKS, shown_occurrence, view
from .findings_dedup import suspected
from .findings_redact import UNSUPPORTED
from .findings_state import STATES
from .policy import now, stamp

LIMITS = (
    "Imported findings are reports from their source. BlackScope did not discover, test or reproduce them.",
    "Reviewer names are local attestations, not authenticated identities.",
    "Closure records a different named reviewer's decision, not proof that a fix works.",
    "An item missing from a later file is not present in that file. It is not fixed.",
    "The history detects accidental or partial changes. It is not tamper proof.",
    UNSUPPORTED,
)
LABELS = {
    "external-report": "External reports awaiting review",
    "needs-evidence": "Needs evidence",
    "confirmed": "Human-confirmed issues",
    "remediation-claimed": "Remediation claims awaiting independent review",
    "closed": "Independently reviewed closures",
    "false-positive": "Rejected as false positive",
    "duplicate": "Marked as duplicates",
}
SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "none",
}


def views(record):
    return [view(record, key) for key in sorted(record.items)]


def summary(record, items=None, pairs=None):
    items = views(record) if items is None else items
    pairs = suspected(record.items, record.distinct) if pairs is None else pairs
    states = Counter(item["state"] for item in items)
    claims = Counter(claim for item in items for claim in item["source_claims"])
    checks = Counter(check for item in items for check in item["checks"])
    return {
        "imports": len(record.imports),
        "items": len(items),
        "counts": {state: states[state] for state in STATES},
        "source_claims": dict(sorted(claims.items())),
        "checks": {check: checks[check] for check in CHECKS},
        "suspected_duplicates": len(pairs[0]),
        "suspected_truncated": pairs[1],
        "awaiting_independent_review": [
            item["id"] for item in items if item["state"] == "remediation-claimed"
        ],
    }


def status(record, context):
    return {
        "record_id": record.key,
        "expires": context["authorization"]["expires"],
        **summary(record),
        "limits": list(LIMITS),
    }


def duplicates(record):
    pairs, truncated = suspected(record.items, record.distinct)
    return {
        "record_id": record.key,
        "exact": [
            {"id": key, "occurrences": len(item["occurrences"])}
            for key, item in sorted(record.items.items())
            if len(item["occurrences"]) > 1
        ],
        "suspected": pairs,
        "suspected_truncated": truncated,
        "decided": [
            {"id": key, "duplicate_of": item["duplicate_of"]}
            for key, item in sorted(record.items.items())
            if item["duplicate_of"]
        ],
        "distinct": record.distinct,
    }


def document(record, context):
    items = views(record)
    pairs = suspected(record.items, record.distinct)
    return {
        "schema": "blackscope-findings-report/1",
        "record_id": record.key,
        "generated": stamp(now()),
        "revision": record.previous,
        "organization": context["authorization"]["organization"],
        "expires": context["authorization"]["expires"],
        "summary": summary(record, items, pairs),
        "imports": [
            {name: value for name, value in entry.items() if name != "items"}
            for entry in record.imports
        ],
        "items": items,
        "suspected_duplicates": pairs[0],
        "limits": list(LIMITS),
    }


def escape(text):
    """Make text inert in Markdown, embedded HTML and automatic links."""
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]{}()#|~!$])", r"\\\1", text)
    text = re.sub(r"(?i)(:)(?=//)|(?<=www)(\.)|(@)", r"\\\g<0>", text)
    return re.sub(r"(?m)^(\s*)([-+=:]|[0-9]+(?=[.)]))", _line_start, text)


def _line_start(match):
    mark = match[2]
    if mark.isdigit():
        return f"{match[1]}{mark}\\"
    return f"{match[1]}\\{mark}"


def inline(text):
    return " ".join(escape(text).split())


def quote(text):
    return "\n".join(
        f"> {inline(line)}" if line.strip() else ">" for line in text.split("\n")
    )


def _item(item):
    lines = [
        f"### {item['id']}: {inline(item['title'])}",
        "",
        f"- State: {item['state']}"
        + (f" of {item['duplicate_of']}" if item["duplicate_of"] else ""),
        f"- Severity reported by source: {', '.join(item['severities'])}",
        f"- Category: {inline(item['category'])}",
        f"- Component: {inline(item['component'] or 'not stated')}",
    ]
    if item["location"]:
        lines.append(f"- Location: {inline(item['location'])}")
    sources = sorted({entry["source"] for entry in item["occurrences"]})
    lines += [
        f"- Reported by: {', '.join(map(inline, sources))}, {len(item['occurrences'])} time(s)",
        f"- Source claims, not verified: {', '.join(item['source_claims']) or 'none'}",
        f"- Evidence checks: {', '.join(item['checks']) or 'nothing flagged'}",
    ]
    if item["conflicts"]:
        lines.append(f"- Conflicts between reports: {', '.join(item['conflicts'])}")
    if not item["present_in_latest_import"]:
        lines.append(
            "- Not present in the latest file from its source. Not proof of a fix."
        )
    if item["reported_after_closure"]:
        lines.append("- Reported again after closure. Consider reopening it.")
    for heading, key in (
        ("Description", "description"),
        ("Suggested fix", "remediation"),
    ):
        if item[key]:
            lines += ["", f"{heading} from the source:", "", quote(item[key])]
    if item["evidence"]:
        lines += ["", "Evidence listed by the source:", ""]
        for proof in item["evidence"]:
            digest = f", SHA-256 {proof['sha256']}" if proof["sha256"] else ""
            lines.append(
                f"- {inline(proof['reference']) or '(blank)'} ({inline(proof['kind'])}{digest})"
            )
    lines += ["", "History:", ""]
    for entry in item["history"]:
        who = f" by {inline(entry['by'])}" if entry["by"] else ""
        lines.append(f"- {entry['at']} {entry['action']}{who}: {entry['to']}")
        if entry["reason"]:
            lines.append(f"  Reason: {inline(entry['reason'])}")
        if entry["evidence"]:
            lines.append(f"  Evidence: {', '.join(map(inline, entry['evidence']))}")
    return [*lines, ""]


def markdown(report):
    totals = report["summary"]
    lines = [
        "# BlackScope · Private review of imported findings",
        "",
        f"Organization: {inline(report['organization'])}",
        "",
        f"Record {report['record_id']}, generated {report['generated']}. Delete by {report['expires']}.",
        "",
        "## Summary",
        "",
        "| Kind | Items |",
        "| --- | --- |",
        *(f"| {LABELS[state]} | {totals['counts'][state]} |" for state in STATES),
        "",
        "Claims made by the sources themselves (never treated as verified): "
        + (
            ", ".join(
                f"{name} {count}" for name, count in totals["source_claims"].items()
            )
            or "none"
        )
        + ".",
        "",
        "## Evidence gaps",
        "",
    ]
    gaps = [f"- {name}: {count}" for name, count in totals["checks"].items() if count]
    lines += gaps or ["Nothing flagged. This does not mean the findings are correct."]
    lines += ["", "## Suspected duplicates awaiting a decision", ""]
    pairs = report["suspected_duplicates"]
    lines += [
        f"- {pair['items'][0]} and {pair['items'][1]}: {', '.join(pair['reasons'])}"
        for pair in pairs
    ] or ["None."]
    if totals["suspected_truncated"]:
        lines.append("- More pairs exist than are listed. Resolve these first.")
    order = (
        "remediation-claimed",
        "confirmed",
        "external-report",
        "needs-evidence",
        "closed",
        "false-positive",
        "duplicate",
    )
    for state in order:
        chosen = [item for item in report["items"] if item["state"] == state]
        if chosen:
            lines += ["", f"## {LABELS[state]}", ""]
            for item in chosen:
                lines += _item(item)
    lines += ["", "## Limits", "", *(f"- {text}" for text in report["limits"]), ""]
    return "\n".join(lines)


def _message(text):
    """SARIF plain text gives [text](target) a meaning. Remove it."""
    return text.replace("](", "]\\(").replace("[", "\\[").replace("]", "\\]")


def sarif(report):
    runs = {}
    for item in report["items"]:
        latest = item["occurrences"][-1]
        run = runs.setdefault((latest["source"], latest["format"]), {})
        run.setdefault("items", []).append(item)
        run["version"] = latest["source_version"]
    output = []
    for (source, _), run in sorted(runs.items()):
        rules, results = {}, []
        for item in run["items"]:
            rule = item["rule"] or item["category"]
            rules.setdefault(
                rule,
                {
                    "id": rule,
                    "shortDescription": {"text": _message(item["title"] or rule)},
                },
            )
            places = item["_places"]
            result = {
                "ruleId": rule,
                "level": SARIF_LEVELS[item["severity"]],
                "message": {"text": _message(item["description"] or item["title"])},
                "properties": {
                    "blackscope/id": item["id"],
                    "blackscope/state": item["state"],
                    "blackscope/duplicateOf": item["duplicate_of"],
                    "blackscope/checks": item["checks"],
                    "blackscope/occurrences": len(item["occurrences"]),
                    "blackscope/history": item["history"],
                    "source/claims": item["source_claims"],
                    "source/severities": item["severities"],
                    "source/evidence": [
                        proof["reference"] for proof in item["evidence"]
                    ],
                },
            }
            locations = {}
            if places:
                artifact = {"uri": places["uri"]}
                if places["base"]:
                    artifact["uriBaseId"] = places["base"]
                physical = {"artifactLocation": artifact}
                region = {
                    name: places[key]
                    for name, key in (("startLine", "line"), ("startColumn", "column"))
                    if places[key] is not None
                }
                if "startLine" in region:
                    physical["region"] = region
                locations["physicalLocation"] = physical
            if item["component"] and (not places or places["uri"] != item["component"]):
                locations["logicalLocations"] = [
                    {"fullyQualifiedName": item["component"]}
                ]
            if locations:
                result["locations"] = [locations]
            results.append(result)
        output.append(
            {
                "tool": {
                    "driver": {
                        "name": source,
                        **({"version": run["version"]} if run["version"] else {}),
                        "rules": [rules[name] for name in sorted(rules)],
                    }
                },
                "results": results,
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": output,
        "properties": {
            "blackscope/recordId": report["record_id"],
            "blackscope/generated": report["generated"],
            "blackscope/limits": report["limits"],
        },
    }


def render(record, context, form):
    report = document(record, context)
    if form == "markdown":
        return markdown(report)
    if form == "sarif":
        for item in report["items"]:
            item["_places"] = shown_occurrence(record.items[item["id"]])["location"]
        report = sarif(report)
    return json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n"
