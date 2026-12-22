"""Check that every export tells the same, supported story about each item."""

import html
import json
import re
from collections import Counter

from evaluation.cases import STATES, entries, expand, references

REPORT = "blackscope-findings-report/1"
HEADING = re.compile(r"(?m)^### (\S+): .*\n\n- State: ([a-z-]+)")
LISTED = re.compile(  # Earlier versions print the severity in a column.
    r"(?m)^(\S+)  ([a-z-]+)(?:, reported as | +)(critical|high|medium|low|informational)\b"
)
CONFLICTS = re.compile(r"(?m)^Conflicts between reports: (.*)$")
COUNTED = re.compile(r"(?m)^ +(?P<count>[0-9]+)  (?P<label>[A-Z].*)$")
TOTAL = re.compile(r"(?m)^\| (?P<label>[^|\n]+) \| (?P<count>[0-9]+) \|$")
LABELS = {  # Every wording a measured version has used.
    "External reports awaiting review": "external_report",
    "Needs evidence": "needs_evidence",
    "Human-confirmed issues": "confirmed",
    "Confirmed by a named reviewer": "confirmed",
    "Remediation claims awaiting independent review": "remediation_claimed",
    "Fixes claimed, waiting for a second person": "remediation_claimed",
    "Independently reviewed closures": "closed",
    "Closed after review under a second name": "closed",
    "Rejected as false positive": "false_positive",
    "Marked as duplicates": "duplicate",
}
MARK = re.compile(r"\[redacted[^\]]*\]")
FIELDS = ("title", "description", "remediation")
CHECKS = (
    "JSON export: summary counts",
    "JSON export: state of every item",
    "Markdown export: summary counts and state of every item",
    "SARIF export: state of every item",
    "items with their own title, text, fix and location in every readable output",
    "items with a severity their source gave",
    "duplicates with their conflicts shown",
    "steps in the history with who, why and evidence",
    "fields that held a secret included in the redaction counts",
    "fields with a secret that keep some of their other words",
    "terminal: summary counts and state of every item",
    "terminal: severity, conflicts and history of every item",
)


def unmarked(document):
    """Undo Markdown escapes and HTML entities, which hide nothing from a reader."""
    return html.unescape(re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", document))


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def parsed(documents):
    for document in documents:
        try:
            value = json.loads(document)
        except ValueError:
            continue
        if isinstance(value, dict):
            yield value


def json_export(result):
    """Return the last full JSON export, or an empty one."""
    found = [
        value
        for value in parsed(result["surfaces"]["json"])
        if value.get("schema") == REPORT
    ]
    return found[-1] if found else {"items": [], "summary": {"counts": {}}}


def plain(counts):
    return {key.replace("-", "_"): number for key, number in counts.items() if number}


def joined(text):
    """Drop line breaks and marks that depend on the width of the terminal."""
    return re.sub(r"\s|`", "", re.sub(r"(?m)^ +\| ", "", text))


def terminal_details(result):
    """Read the severity, conflicts and whole text that show gives for each item."""
    details = {}
    for text in result["surfaces"]["terminal"]:
        item, conflicts = LISTED.match(text), CONFLICTS.search(text)
        if item and conflicts:
            differ = set(conflicts[1].split(", ")) - {"none"}
            details[item[1]] = item[3], differ, joined(text)
    return details


def numbered(pattern, text):
    """Read a summary by its labels. It must list every state once."""
    found = [
        (LABELS.get(row["label"]), int(row["count"])) for row in pattern.finditer(text)
    ]
    whole = sorted(str(state) for state, _ in found) == sorted(STATES)
    return plain(dict(found)) if whole else {}


def json_states(export):
    states = {item["id"]: item["state"].replace("-", "_") for item in export["items"]}
    return plain(export["summary"]["counts"]), states


def markdown_states(result):
    """Read the summary table and the state line under every item heading."""
    text = "\n".join(result["surfaces"]["markdown"])
    table = text.partition("\n## Summary\n")[2].partition("\n## ")[0]
    totals = numbered(TOTAL, table)
    found = [(name, state.replace("-", "_")) for name, state in HEADING.findall(text)]
    states = dict(found) if len(dict(found)) == len(found) else {}
    return totals, states


def markdown_sections(result):
    """Give the readable text of each item's own part of the report."""
    text = "\n".join(result["surfaces"]["markdown"])
    starts = [match.start() for match in HEADING.finditer(text)]
    sections = {}
    for start, end in zip(starts, [*starts[1:], len(text)], strict=False):
        part = text[start:end].split("\n## ")[0]
        name = HEADING.match(part)[1]
        sections[name] = flat(unmarked(re.sub(r"(?m)^> ?", "", part)))
    return sections


def terminal_states(result):
    """Read the counts in status and the states that list and show both give."""
    text = "\n".join(result["surfaces"]["terminal"])
    states = {}
    for name, state, _ in LISTED.findall(text):
        states.setdefault(name, []).append(state.replace("-", "_"))
    return numbered(COUNTED, text), states


def sarif_states(result):
    return {
        row.get("properties", {}).get("blackscope/id"): row.get("properties", {})
        .get("blackscope/state", "")
        .replace("-", "_")
        for value in parsed(result["surfaces"]["sarif"])
        for run in value.get("runs", [])
        for row in run["results"]
    }


def acted(result):
    """Give the state counts that each kind of export shows."""
    export = json_export(result)
    totals, states = markdown_states(result)
    printed, seen = terminal_states(result)
    return [
        plain(result["summary"]),
        *json_states(export)[:1],
        plain(Counter(json_states(export)[1].values())),
        totals,
        plain(Counter(states.values())),
        plain(Counter(sarif_states(result).values())),
        printed,
        *(Counter(row) for row in zip(*seen.values(), strict=False)),
    ]


def source(item):
    """Give the text and place one input finding states."""
    if "ruleId" not in item:
        return {name: item[name] for name in FIELDS} | {"location": ""}
    place = item.get("locations", [{}])[0].get("physicalLocation", {})
    uri = place.get("artifactLocation", {}).get("uri", "")
    return {"description": item["message"]["text"], "location": uri}


def words(text):
    return set(re.findall(r"[a-z]{3,}", MARK.sub(" ", text).casefold()))


def visible(text):
    """Drop control characters, which no output should carry."""
    return re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", "", text)


def flat(text):
    """Compare text as read: without line breaks or the marks of code spans."""
    return " ".join(text.replace("`", "").split())


def told(own, item, markdown, terminal):
    """Tell whether JSON, Markdown and the terminal all carry what one finding states."""
    own = {name: visible(text) for name, text in own.items()}
    return (
        all(visible(item[name]) == own[name] for name in FIELDS if name in own)
        and own["location"] in (item["location"] or "")
        and all(joined(text) in terminal for text in own.values())
        and all(
            flat(line) in markdown for text in own.values() for line in text.split("\n")
        )
    )


def examine(label, scenario, raw, result, first, reached):
    """Return (right, total) and the names of what is wrong, for each check."""
    found = {name: [0, 0, []] for name in CHECKS}

    def tally(check, right, name=""):
        found[check][0] += bool(right)
        found[check][1] += 1
        if not right:
            found[check][2].append(name)

    export = json_export(result)
    items = {item["id"]: item for item in export["items"]}
    counts, states = json_states(export)
    totals, listed = markdown_states(result)
    records = {
        name: result["items"][name]["record"] if name in result["items"] else None
        for name in label["items"]
    }
    expected = {record: reached[first[name]] for name, record in records.items()}
    supported = dict(Counter(reached.values()))
    tally(CHECKS[0], counts == supported == plain(result["summary"]))
    tally(CHECKS[1], states == expected)
    tally(CHECKS[2], (totals, listed) == (supported, expected))
    tally(CHECKS[3], sarif_states(result) == expected)
    twice = {record: [state] * 2 for record, state in expected.items()}
    tally(CHECKS[10], terminal_states(result) == (supported, twice))

    given = dict(zip(references(scenario), entries(scenario), strict=True))
    written = dict(zip(references(raw), entries(raw), strict=True))
    secrets = [expand(row["text"], {}) for row in label["secrets"]]
    sections = markdown_sections(result)
    details = terminal_details(result)
    accepted = [
        event
        for event, step in zip(scenario["events"], label["events"], strict=True)
        if step["outcome"] != "denied"
    ]
    clusters = {}
    for name in label["items"]:
        clusters.setdefault(first[name], []).append(name)
    for lead, members in clusters.items():
        shown = [items.get(records[name]) for name in members]
        whole = all(shown)
        severity, differ, text = details.get(records[lead], (None, None, ""))
        section = sections.get(records[lead], "")
        texts = [json.dumps(written[name], ensure_ascii=False) for name in members]
        if not any("{{" in text for text in texts) and not any(
            secret in value
            for name in members
            for value in source(given[name]).values()
            for secret in secrets
        ):
            tally(
                CHECKS[4],
                whole
                and any(
                    told(source(given[n]), shown[0], section, text) for n in members
                ),
                lead,
            )
        severities = {label["items"][name]["severity"] for name in members}
        tally(CHECKS[5], whole and shown[0]["severity"] in severities, lead)
        claims = {frozenset(label["items"][name]["claims"]) for name in members}
        conflicts = {"severity"} if len(severities) > 1 else set()
        conflicts |= {"source-claims"} if len(claims) > 1 else set()
        typed = [
            value
            for event in accepted
            if event["item"] in members
            for value in (event["by"], event["reason"], *event["evidence"])
        ]
        tally(
            CHECKS[11],
            severity in severities
            and differ == conflicts
            and all(joined(value) in text for value in typed),
            lead,
        )
        if len(members) > 1:
            tally(CHECKS[6], whole and set(shown[0]["conflicts"]) == conflicts, lead)

    for number, event in enumerate(scenario["events"]):
        step = label["events"][number]
        if step["outcome"] == "denied":
            continue
        item = items.get(records[event["item"]], {"history": []})
        tally(
            CHECKS[7],
            any(
                entry["by"] == event["by"]
                and entry["reason"] == event["reason"]
                and entry["evidence"] == event["evidence"]
                and entry["to"].replace("-", "_") == step["state"]
                for entry in item["history"]
            ),
            f"step {number + 1}",
        )

    if secrets:
        counted = sum(
            sum(value["redactions"].values())
            for value in parsed(result["surfaces"]["json"])
            if "file_sha256" in value and "redactions" in value
        )
        held = sum(
            any(secret in text for secret in secrets)
            for text in strings(scenario["files"])
        )
        found[CHECKS[8]][0] += min(counted, held)
        found[CHECKS[8]][1] += held
    for name, item in given.items():
        for field, text in source(item).items():
            if field == "location" or not any(secret in text for secret in secrets):
                continue
            rest = text
            for secret in secrets:
                rest = rest.replace(secret, " ")
            if words(rest):
                kept = items.get(records[name], {}).get(field) or ""
                tally(CHECKS[9], words(rest) & words(kept), f"{name} {field}")
    return found
