"""Provisional: one step for each class, until BLAC-70's rules are merged."""

from .weakness import FOUND, RULES

HIGH = {
    "sql-injection",
    "command-injection",
    "code-injection",
    "path-traversal",
    "ssrf",
}


def severity(entry):
    if entry["class"] in HIGH:
        return "high", "a stranger could use it"
    return "medium", "it needs more than one step"


def recommend(entries):
    steps = {}
    for entry in entries:
        if not entry["test_code"]:
            steps.setdefault((entry["severity"], entry["class"]), []).append(entry)
    order = ("high", "medium", "low")
    return [
        {
            "id": f"provisional-{name}",
            "title": RULES[name][0],
            "class": name,
            "severity": level,
            "could": "Not written yet.",
            "why": "",
            "replacement": "Not written yet.",
            "sources": [],
            "items": [e["id"] for e in held],
            "check_items": [e["id"] for e in held if e["certainty"] != FOUND],
        }
        for (level, name), held in sorted(
            steps.items(), key=lambda s: (order.index(s[0][0]), s[0][1])
        )
    ], []
