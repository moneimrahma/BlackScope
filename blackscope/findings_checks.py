"""Describe what supports an item. Never change its state or severity."""

from functools import lru_cache

from .findings_import import SEVERITIES
from .findings_redact import possible_secret

CHECKS = (
    "no-evidence",
    "reference-malformed",
    "digest-malformed",
    "reference-digest-conflict",
    "claim-without-evidence",
    "severity-without-evidence",
    "contradictory-claims",
    "possible-secret",
)
_doubtful = lru_cache(maxsize=65536)(possible_secret)


def claimed(finding):
    return {name for name, value in finding["claims"].items() if value}


def evidence(item):
    seen, result = set(), []
    for finding in item["occurrences"]:
        for proof in finding["evidence"]:
            key = tuple(sorted((name, str(value)) for name, value in proof.items()))
            if key not in seen:
                seen.add(key)
                result.append(proof)
    return result


def _texts(item):
    """Everything stored for an item that people wrote. Fingerprints and digests
    look random by nature, so checking them would say nothing."""
    names = (
        "source",
        "source_version",
        "source_id",
        "rule",
        "title",
        "category",
        "component",
        "description",
        "remediation",
    )
    for finding in item["occurrences"]:
        yield from (finding[name] for name in names)
        if finding["location"]:
            yield from (finding["location"]["uri"], finding["location"]["base"])
        for proof in finding["evidence"]:
            yield from (proof["reference"], proof["kind"])
    for entry in item["history"]:
        yield from (entry["by"], entry["reason"], *entry["evidence"])


def may_hold_secret(item):
    return any(text and _doubtful(text) for text in set(_texts(item)))


def checks(item):
    proofs = evidence(item)
    usable = any(p["held"] and not p["reference_malformed"] for p in proofs)
    digests = {}
    for proof in proofs:
        if proof["sha256"] and not proof["reference_malformed"]:
            digests.setdefault(proof["reference"], set()).add(proof["sha256"])
    claims = [claimed(finding) for finding in item["occurrences"]]
    severe = any(f["severity"] in ("critical", "high") for f in item["occurrences"])
    found = {
        "no-evidence": not proofs,
        "reference-malformed": any(p["reference_malformed"] for p in proofs),
        "digest-malformed": any(p["digest_malformed"] for p in proofs),
        "reference-digest-conflict": any(len(v) > 1 for v in digests.values()),
        "claim-without-evidence": not usable
        and any(values & {"verified", "fixed"} for values in claims),
        "severity-without-evidence": not usable and severe,
        "contradictory-claims": any(
            "false-positive" in values and values & {"verified", "fixed"}
            for values in claims
        ),
        "possible-secret": may_hold_secret(item),
    }
    return [name for name in CHECKS if found[name]]


def place(location):
    if location is None:
        return None
    base = f"{location['base']}:" if location["base"] else ""
    numbers = (location["line"], location["column"])
    return base + ":".join(
        [location["uri"], *(str(number) for number in numbers if number is not None)]
    )


def shown_occurrence(item):
    """The most severe report in the latest import supplies every shown field."""
    latest = max(finding["sequence"] for finding in item["occurrences"])
    return min(
        (f for f in item["occurrences"] if f["sequence"] == latest),
        key=lambda finding: SEVERITIES.index(finding["severity"]),
    )


def view(record, key):
    """The one representation used by every command and export."""
    item = record.items[key]
    occurrences = item["occurrences"]
    origins = {(f["format"], f["source"]) for f in occurrences}
    related = [
        finding
        for other in (key, *sorted(record.dependents.get(key, ())))
        for finding in record.items[other]["occurrences"]
    ]
    covering = [
        entry["sequence"]
        for entry in record.imports
        if any((entry["format"], source) in origins for source in entry["sources"])
    ]
    shown = shown_occurrence(item)
    latest = shown["sequence"]
    closed = max(
        (e["sequence"] for e in item["history"] if e["action"] == "close"), default=0
    )
    severities = {finding["severity"] for finding in occurrences}
    conflicts = []
    if len({finding["severity"] for finding in related}) > 1:
        conflicts.append("severity")
    if len({frozenset(claimed(finding)) for finding in related}) > 1:
        conflicts.append("source-claims")
    return {
        "id": key,
        "state": item["state"],
        "duplicate_of": item["duplicate_of"],
        "duplicates": sorted(record.dependents.get(key, ())),
        "title": shown["title"],
        "rule": shown["rule"],
        "category": shown["category"],
        "component": shown["component"],
        "location": place(shown["location"]),
        "severity": shown["severity"],
        "severities": [name for name in SEVERITIES if name in severities],
        "description": shown["description"],
        "remediation": shown["remediation"],
        "evidence": evidence(item),
        "source_claims": sorted(set().union(*map(claimed, occurrences))),
        "checks": checks(item),
        "conflicts": conflicts,
        "present_in_latest_import": latest == max(covering),
        "reported_after_closure": item["state"] == "closed"
        and any(
            finding["sequence"] > closed and "absent" not in finding["claims"]
            for finding in occurrences
        ),
        "occurrences": [
            {
                "sequence": finding["sequence"],
                "position": finding["position"],
                "format": finding["format"],
                "source": finding["source"],
                "source_version": finding["source_version"],
                "source_id": finding["source_id"],
                "component": finding["component"],
                "location": place(finding["location"]),
                "severity": finding["severity"],
                "claims": finding["claims"],
                "source_kind": finding["source_kind"],
                "source_baseline": finding["source_baseline"],
                "redactions": finding["redactions"],
            }
            for finding in occurrences
        ],
        "history": item["history"],
    }
