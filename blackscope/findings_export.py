"""Render private JSON, Markdown and SARIF from one verified record."""

import json
import re
from collections import Counter

from .findings_checks import CHECKS, shown_occurrence, view
from .findings_dedup import suspected
from .findings_import import SEVERITIES
from .findings_redact import UNSUPPORTED
from .findings_state import STATES
from .guidance import many
from .policy import now, stamp

LIMITS = (
    "Imported findings are reports from their source. BlackScope did not discover, test or reproduce them.",
    "BlackScope records evidence references as typed. It does not open them or check that they exist.",
    "Reviewer names are local attestations, not authenticated identities.",
    "Closure records a decision under a second name. It does not prove that a fix works or that two people were involved.",
    "An item missing from a later file is not present in that file. It is not fixed.",
    "The history detects accidental or partial changes. It is not tamper proof.",
    UNSUPPORTED,
)
LABELS = {
    "external-report": "External reports awaiting review",
    "needs-evidence": "Needs evidence",
    "confirmed": "Confirmed by a named reviewer",
    "remediation-claimed": "Fixes claimed, waiting for a second person",
    "closed": "Closed after review under a second name",
    "false-positive": "Rejected as false positive",
    "duplicate": "Marked as duplicates",
}
GAPS = {
    "no-evidence": "the source gave no evidence",
    "reference-malformed": "an evidence reference is unusable",
    "digest-malformed": "an evidence digest is not a SHA-256",
    "reference-digest-conflict": "one reference has different digests",
    "claim-without-evidence": "the source claims a result without evidence",
    "severity-without-evidence": "rated high or critical without evidence",
    "contradictory-claims": "the source contradicts itself",
}
START_CLEAN = (
    "If a secret is there, start a new record without it: clean the source file, or "
    "leave it out of what you type. Then revoke and delete this one, because its "
    "history keeps the text."
)
NONE_FLAGGED = "No item was flagged. That does not mean the text is free of secrets."
ADDRESS = re.compile("([A-Za-z0-9.+_-]+@[A-Za-z0-9._-]+)")
NO_GAPS = "no gaps in the listed references (BlackScope did not open them)"
OPEN = {
    "confirmed": "Fix",
    "remediation-claimed": "Ask a second person to check the fix for",
    "needs-evidence": "Get evidence for",
    "external-report": "Decide whether this is real:",
}
SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "none",
}


def urgency(item):
    """Open items first, then by the severity their source gave."""
    order = [*OPEN, *(state for state in STATES if state not in OPEN)]
    return (
        item["state"] not in OPEN,
        SEVERITIES.index(item["severity"]),
        order.index(item["state"]),
        item["id"],
    )


def attention(keys, record):
    """What to say before anything else about text that may still hold a secret."""
    if not keys:
        return NONE_FLAGGED
    shown = ", ".join(keys[:10])
    if len(keys) > 10:
        listing = f"blackscope findings list {record}"
        shown += f" and {len(keys) - 10} more, marked in {listing}"
    read = "Read it." if len(keys) == 1 else "Read them."
    count = many(len(keys), "item")
    return f"{count} may still contain a secret: {shown}. {read} {START_CLEAN}"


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
        "possible_secrets": [
            item["id"] for item in items if "possible-secret" in item["checks"]
        ],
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
    """The private report. Hashes that depend on the original file stay out,
    because they would confirm a guess about a redacted value."""
    items = views(record)
    pairs = suspected(record.items, record.distinct)
    totals = summary(record, items, pairs)
    return {
        "attention": attention(totals["possible_secrets"], record.key),
        "schema": "blackscope-findings-report/1",
        "record_id": record.key,
        "generated": stamp(now()),
        "revision": record.sequence,
        "organization": context["authorization"]["organization"],
        "expires": context["authorization"]["expires"],
        "summary": totals,
        "imports": [
            {
                name: value
                for name, value in entry.items()
                if name not in ("items", "file_sha256")
            }
            for entry in record.imports
        ],
        "items": items,
        "suspected_duplicates": pairs[0],
        "limits": list(LIMITS),
    }


def escape(text):
    """Make text inert in Markdown, embedded HTML and automatic links."""
    parts = ADDRESS.split(text)
    # GitHub links addresses after it resolves escapes. Only code stops that.
    parts[1::2] = [f"`{part}`" for part in parts[1::2]]
    parts[::2] = map(_escape, parts[::2])
    return "".join(parts)


def _escape(text):
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]{}()#|~!$])", r"\\\1", text)
    text = re.sub(r"(?i)(?<=www)\.", r"\\.", text)
    text = re.sub(r"/(?=/)", r"/\\", text).replace("@", "&#64;")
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
        f"- Reported by: {', '.join(map(inline, sources))}, {many(len(item['occurrences']), 'time')}",
        f"- Source claims, not verified: {', '.join(item['source_claims']) or 'none'}",
        f"- Missing information: {', '.join(GAPS[name] for name in item['checks'] if name in GAPS) or NO_GAPS}",
    ]
    if "possible-secret" in item["checks"]:
        lines.insert(3, "- **May still contain a secret.** Read the text below.")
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


def _start(items):
    """Name one action first. Severity is the source's rating, not BlackScope's."""
    waiting = sorted((i for i in items if i["state"] in OPEN), key=urgency)
    if not waiting:
        return ["No open items. This does not show that the service is secure."]
    first = waiting[0]
    why = f"Its source rates it {first['severity']}"
    if "severity-without-evidence" in first["checks"]:
        why += " but supplied no usable evidence"
    count = len(waiting)
    return [
        f'**First action:** {OPEN[first["state"]]} "{inline(first["title"])}" ({first["id"]}). {why}.',
        "",
        f"**Still open:** {many(count, 'item')}. "
        "**Unknown:** BlackScope has not tested any of these.",
    ]


def markdown(report):
    totals = report["summary"]
    lines = [
        "# BlackScope · Private review of imported findings",
        "",
        *(
            [f"> **Attention:** {report['attention']}", ""]
            if totals["possible_secrets"]
            else []
        ),
        f"Organization: {inline(report['organization'])}",
        "",
        f"Record {report['record_id']}, generated {report['generated']}. Delete by {report['expires']}.",
        "",
        "## Start here",
        "",
        *_start(report["items"]),
        "",
        "## Summary",
        "",
        "| Kind | Items |",
        "| --- | --- |",
        *(f"| {LABELS[state]} | {totals['counts'][state]} |" for state in STATES),
        "",
        "Names were typed, not verified. One person can use two names.",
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
        "## Missing information",
        "",
    ]
    gaps = [
        f"- {GAPS[name]}: {count}"
        for name, count in totals["checks"].items()
        if count and name in GAPS
    ]
    lines += gaps or [
        f"{NO_GAPS[0].upper()}{NO_GAPS[1:]}. This does not mean the findings are correct."
    ]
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
        chosen = sorted(
            (item for item in report["items"] if item["state"] == state), key=urgency
        )
        if chosen:
            lines += ["", f"## {LABELS[state]}", ""]
            for item in chosen:
                lines += _item(item)
    lines += ["", "## Limits", "", *(f"- {text}" for text in report["limits"]), ""]
    return "\n".join(lines)


def _message(text):
    """SARIF plain text gives [text](target) a meaning. Remove it."""
    return text.replace("](", "]\\(").replace("[", "\\[").replace("]", "\\]")


def _rule_title(items, rule):
    """Describe a rule only in words its source gave the rule itself."""
    titles = {item["title"] for item in items if item["rule"] == rule}
    if len(titles) != 1:
        return {}
    return {"shortDescription": {"text": _message(titles.pop())}}


def _text(item):
    """BlackScope JSON has no rule text, so its own title goes in the message."""
    parts = [item["description"] or item["title"]]
    if item["rule"] is None and item["description"]:
        parts.insert(0, item["title"])
    return _message("\n\n".join(parts))


def sarif(report):
    runs, versions = {}, {}
    for item in report["items"]:
        for entry in item["occurrences"]:
            source = entry["source"], entry["format"]
            seen = entry["sequence"], entry["source_version"]
            if source not in versions or seen[0] >= versions[source][0]:
                versions[source] = seen
        runs.setdefault(source, []).append(item)
    output = []
    for (source, form), items in sorted(runs.items()):
        version = versions[source, form][1]
        names = sorted({item["rule"] or item["category"] for item in items})
        results = []
        for item in items:
            shown = item["_shown"]
            places = shown["location"]
            result = {
                "ruleId": item["rule"] or item["category"],
                **({"kind": shown["source_kind"]} if shown["source_kind"] else {}),
                "level": SARIF_LEVELS[item["severity"]],
                "message": {"text": _text(item)},
                "properties": {
                    "blackscope/id": item["id"],
                    "blackscope/state": item["state"],
                    "blackscope/duplicateOf": item["duplicate_of"],
                    "blackscope/checks": item["checks"],
                    "blackscope/occurrences": len(item["occurrences"]),
                    "blackscope/history": item["history"],
                    "source/title": item["title"],
                    "source/version": shown["source_version"],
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
                        **({"version": version} if version else {}),
                        "rules": [
                            {"id": name, **_rule_title(items, name)} for name in names
                        ],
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
            "blackscope/attention": report["attention"],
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
            item["_shown"] = shown_occurrence(record.items[item["id"]])
        report = sarif(report)
    return json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n"
