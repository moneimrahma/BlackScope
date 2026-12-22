"""Order and compare imported findings with fixed rules. Never change a record."""

import re

from .findings_checks import view
from .findings_dedup import suspected
from .findings_export import views
from .findings_import import SEVERITIES
from .findings_state import TRANSITIONS

STAGES = {
    "closed": "reported again after closure",
    "remediation-claimed": "claimed as fixed, needs a different reviewer",
    "external-report": "not reviewed yet",
    "needs-evidence": "a reviewer asked for more evidence",
}
GAPS = {
    "claim-without-evidence": "claims verified or fixed without usable evidence",
    "severity-without-evidence": "high or critical without usable evidence",
    "contradictory-claims": "claims contradict each other",
}
SETTLED = ("closed", "false-positive")
KEPT_FIRST = (
    "remediation-claimed",
    "confirmed",
    "needs-evidence",
    "external-report",
)
COMMON = frozenset(
    "and are but can does for from has have into may not one that the their this "
    "was when which will with without".split()
)
FILL_IN = '--by "" --reason ""'


def supported(item):
    return any(
        proof["held"] and not proof["reference_malformed"] for proof in item["evidence"]
    )


def order(record):
    """List items that wait for a review decision, most urgent first."""

    def place(item):
        return (
            SEVERITIES.index(item["severities"][0]),
            list(STAGES).index(item["state"]),
            not supported(item),
            -len({entry["source"] for entry in item["occurrences"]}),
            item["id"],
        )

    return sorted(
        (
            item
            for item in views(record)
            if item["state"] in STAGES
            and (item["state"] != "closed" or item["reported_after_closure"])
        ),
        key=place,
    )


def reasons(item):
    sources = len({entry["source"] for entry in item["occurrences"]})
    found = [f"{item['severities'][0]} severity reported", STAGES[item["state"]]]
    if sources > 1:
        found.append(f"reported by {sources} sources")
    if not supported(item):
        found.append("no usable evidence")
    return found


def gaps(item):
    return [name for name in GAPS if name in item["checks"]]


def claims(record):
    """List open items that claim something evidence should support."""
    return [
        item
        for item in order(record)
        if set(item["source_claims"]) & {"verified", "fixed", "false-positive"}
        or item["severities"][0] in ("critical", "high")
    ]


def _words(item):
    text = f"{item['title']} {item['description'][:2000]}".casefold()
    return set(re.findall(r"[^\W_]{3,}", text)) - COMMON


def overlap(first, second):
    """Compare wording coarsely. High needs most words of both texts to match."""
    one, two = _words(first), _words(second)
    smaller, shared = min(len(one), len(two)), len(one & two)
    if smaller >= 6 and shared / len(one | two) >= 0.6:
        return "high"
    return "some" if smaller >= 4 and shared / smaller >= 0.3 else "low"


def compare(first, second, found):
    """Return a decision to check and the rule behind it."""
    if first["state"] in SETTLED or second["state"] in SETTLED:
        return "undecided", "one is already closed or rejected; check that decision"
    if "redacted-match" in found:
        return "undecided", "equal only after redaction or an omitted address"
    if "shared-evidence" in found:
        return "duplicate", "both point to the same evidence"
    if "same-partial-fingerprint" in found:
        return "duplicate", "the source gave both the same partial fingerprint"
    moved = {"same-rule-different-location", "same-source-id"} & set(found)
    if moved and (
        first["present_in_latest_import"] != second["present_in_latest_import"]
    ):
        return "duplicate", "one left the latest file and the other is in it"
    if overlap(first, second) == "high":
        return "duplicate", "the wording is nearly the same"
    return "undecided", "the recorded facts do not settle it"


def pairs(record):
    """Describe each suspected pair with the item a merge would keep."""
    found, truncated = suspected(record.items, record.distinct)
    items = {key: view(record, key) for pair in found for key in pair["items"]}
    result = []
    for pair in found:
        first, second = (items[key] for key in pair["items"])
        decision, why = compare(first, second, pair["reasons"])
        result.append(
            {
                "items": [first, second],
                "reasons": pair["reasons"],
                "decision": decision,
                "why": why,
                "merge": _merge(first, second),
            }
        )
    result.sort(
        key=lambda pair: (
            min(SEVERITIES.index(item["severities"][0]) for item in pair["items"]),
            [item["id"] for item in pair["items"]],
        )
    )
    return result, truncated


def _merge(first, second):
    """Return (repeat, kept), or None when the workflow would refuse it."""
    if first["state"] in SETTLED or second["state"] in SETTLED:
        return None

    def rank(item):
        return (
            KEPT_FIRST.index(item["state"]),
            not supported(item),
            SEVERITIES.index(item["severities"][0]),
            item["id"],
        )

    kept, repeat = sorted((first, second), key=rank)
    for repeat, kept in ((repeat, kept), (kept, repeat)):
        if repeat["state"] in TRANSITIONS["duplicate"] and not repeat["duplicates"]:
            return repeat["id"], kept["id"]
    return None


def commands(key, pair, decisions):
    """Print what a person would run. Empty values are refused until filled in."""
    first, second = (item["id"] for item in pair["items"])
    lines = []
    if "duplicate" in decisions and pair["merge"]:
        repeat, kept = pair["merge"]
        lines.append(
            f"blackscope findings duplicate {key} {repeat} --of {kept} {FILL_IN}"
        )
    if "separate" in decisions:
        lines.append(f"blackscope findings distinct {key} {first} {second} {FILL_IN}")
    return lines or [
        f"blackscope findings show {key} {first}",
        f"blackscope findings show {key} {second}",
    ]
