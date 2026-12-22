"""Replay an append-only history. The same checks guard new and stored events.

Rules added after records may exist apply to new events only. Checking them on
replay would lock every older record that a stricter rule would now refuse.
"""

import re
import unicodedata

from .findings_redact import hidden, sanitize
from .policy import Denied, exact, require, stamp, timestamp

EVENT = "blackscope-findings-event/1"
INCONSISTENT = "Findings history is inconsistent. Nothing was changed; keep the record private and arrange a manual check"
STATES = (
    "external-report",
    "needs-evidence",
    "confirmed",
    "remediation-claimed",
    "closed",
    "false-positive",
    "duplicate",
)
UNDECIDED = ("external-report", "needs-evidence")
TRANSITIONS = {
    "confirm": dict.fromkeys(UNDECIDED, "confirmed"),
    "reject": dict.fromkeys(UNDECIDED, "false-positive"),
    "needs-evidence": {"external-report": "needs-evidence"},
    "duplicate": dict.fromkeys((*UNDECIDED, "confirmed"), "duplicate"),
    "claim-fixed": {"confirmed": "remediation-claimed"},
    "close": {"remediation-claimed": "closed"},
    "reopen": {
        "remediation-claimed": "confirmed",
        "closed": "confirmed",
        "false-positive": "external-report",
    },
    "split": {"duplicate": "external-report"},
}
SOURCE = ("format", "file_sha256", "prepared", "sources", "ignored", "redactions")
FINDING = (
    "format",
    "position",
    "run",
    "source",
    "source_version",
    "source_id",
    "rule",
    "title",
    "category",
    "component",
    "location",
    "severity",
    "description",
    "remediation",
    "evidence",
    "claims",
    "fingerprints",
    "partial_fingerprints",
    "rule_uncertain",
    "place_uncertain",
    "source_kind",
    "source_baseline",
    "redactions",
)
ACTIONS = (*TRANSITIONS, "distinct")
MAX_REFERENCES = 20
MAX_ITEMS = 5000


def item_id(value):
    require(
        isinstance(value, str) and re.fullmatch("F-[0-9a-f]{16}", value),
        "Item IDs look like F- followed by 16 hexadecimal characters",
    )
    return value


def person(value):
    """Compare names only. This does not authenticate anyone."""
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def usable(reference):
    return bool(reference.strip()) and not hidden(reference)


def attest(by, reason, evidence):
    """Sanitize what a reviewer typed. Refuse names that would be redacted."""
    require(len(by) <= 200, "The name is longer than 200 characters")
    name, removed = sanitize(by)
    require(name, "A name is required")
    require(not removed, "Use a plain name without contact details or secrets")
    require(len(reason) <= 5000, "The reason is longer than 5000 characters")
    why, counts = sanitize(reason, multiline=True)
    require(why, "A reason is required")
    require(len(evidence) <= MAX_REFERENCES, "Too many evidence references")
    references = []
    for value in evidence:
        require(len(value) <= 2000, "An evidence reference is too long")
        require(
            usable(value),
            "An evidence reference is blank or contains control characters",
        )
        reference, found = sanitize(value)
        counts.update(found)
        references.append(reference)
    require(len(references) == len(set(references)), "An evidence reference repeats")
    return {
        "by": name,
        "reason": why,
        "evidence": references,
        "redactions": dict(sorted(counts.items())),
    }


class Record:
    """Current state of one findings record."""

    def __init__(self, key):
        self.key = key
        self.sequence = 0
        self.previous = None
        self.at = None
        self.items = {}
        self.imports = []
        self.distinct = []
        self.dependents = {}
        self.ever_duplicates = {}

    def header(self, action, at):
        return {
            "schema": EVENT,
            "record_id": self.key,
            "sequence": self.sequence + 1,
            "previous": self.previous,
            "at": stamp(at),
            "action": action,
        }

    def apply(self, event, fingerprint, *, new=False):
        """Validate everything first, then change state."""
        common = ("schema", "record_id", "sequence", "previous", "at", "action")
        require(type(event) is dict, INCONSISTENT)
        action = event.get("action")
        if action == "import":
            exact(event, (*common, "source", "findings", "items"))
        else:
            require(action in ACTIONS, INCONSISTENT)
            fields = ("items", "by", "reason", "evidence", "redactions", "target")
            exact(event, (*common, *fields))
        require(
            event["schema"] == EVENT
            and event["record_id"] == self.key
            and event["sequence"] == self.sequence + 1
            and event["previous"] == self.previous,
            INCONSISTENT,
        )
        at = timestamp(event["at"])
        require(
            self.at is None or self.at <= at,
            "The system clock is earlier than the last recorded action",
        )
        if action == "import":
            self._import(event)
        elif action == "distinct":
            self._distinct(event)
        else:
            self._act(event, new)
        self.sequence, self.previous, self.at = event["sequence"], fingerprint, at

    def _import(self, event):
        findings, ids = event["findings"], event["items"]
        exact(event["source"], SOURCE)
        require(
            type(findings) is list and type(ids) is list and len(findings) == len(ids),
            INCONSISTENT,
        )
        for key, finding in zip(ids, findings, strict=True):
            item_id(key)
            exact(finding, FINDING)
        for key, finding in zip(ids, findings, strict=True):
            if key not in self.items:
                self.items[key] = {
                    "id": key,
                    "state": "external-report",
                    "duplicate_of": None,
                    "occurrences": [],
                    "history": [
                        self._entry(event, None, "external-report", None, None, [])
                    ],
                }
            self.items[key]["occurrences"].append(
                finding | {"sequence": event["sequence"]}
            )
        self.imports.append(
            event["source"]
            | {
                "sequence": event["sequence"],
                "at": event["at"],
                "findings": len(findings),
                "items": ids,
            }
        )

    @staticmethod
    def _entry(event, before, after, by, reason, evidence):
        return {
            "sequence": event["sequence"],
            "at": event["at"],
            "action": event["action"],
            "by": by,
            "reason": reason,
            "evidence": evidence,
            "from": before,
            "to": after,
        }

    def _selected(self, event):
        keys = event["items"]
        require(type(keys) is list and 0 < len(keys) <= MAX_ITEMS, "Name an item")
        for key in keys:
            require(
                item_id(key) in self.items, f"{key} is not in this record. See: list"
            )
        require(len(keys) == len(set(keys)), "An item is named twice")
        texts = [event["by"], event["reason"], *event["evidence"]]
        require(all(isinstance(text, str) and text for text in texts), INCONSISTENT)
        return [self.items[key] for key in keys]

    def _distinct(self, event):
        items = self._selected(event)
        require(len(items) >= 2, "Name at least two items that are distinct")
        require(event["target"] is None, INCONSISTENT)
        self.distinct.append(event["items"])
        for item in items:
            item["history"].append(
                self._entry(
                    event,
                    item["state"],
                    item["state"],
                    event["by"],
                    event["reason"],
                    event["evidence"],
                )
            )

    def _act(self, event, new):
        items, action, target = self._selected(event), event["action"], event["target"]
        moves = TRANSITIONS[action]
        for item in items:
            if item["state"] not in moves:
                raise Denied(
                    f"{item['id']} is {item['state']}. "
                    f"{action} needs {' or '.join(moves)}. Nothing was changed"
                )
        if action == "duplicate":
            self._check_target(items, target)
        else:
            require(target is None, INCONSISTENT)
        if action == "confirm":
            require(event["evidence"], "confirm needs at least one evidence reference")
        if action == "close":
            for item in items:
                self._check_closure(item, event, new)
        for item in items:
            before, after = item["state"], moves[item["state"]]
            item["history"].append(
                self._entry(
                    event,
                    before,
                    after,
                    event["by"],
                    event["reason"],
                    event["evidence"],
                )
                | ({"target": target} if target else {})
            )
            if action == "split":
                self.dependents[item["duplicate_of"]].discard(item["id"])
            item["state"], item["duplicate_of"] = after, target
            if target:
                self.dependents.setdefault(target, set()).add(item["id"])
                self.ever_duplicates.setdefault(target, set()).add(item["id"])

    def _check_target(self, items, target):
        require(
            item_id(target) in self.items,
            "The --of item is not in this record. See: list",
        )
        require(
            self.items[target]["state"] != "duplicate",
            f"{target} is itself a duplicate. Point to the item it duplicates",
        )
        for item in items:
            require(item["id"] != target, "An item cannot be a duplicate of itself")
            require(
                not self.dependents.get(item["id"]),
                f"Other items are marked as duplicates of {item['id']}. Split them first",
            )

    @staticmethod
    def _involved(item):
        """Names that confirmed the item, reopened it to confirmed or claimed a fix."""
        return {
            person(entry["by"])
            for entry in item["history"]
            if entry["action"] in ("confirm", "claim-fixed")
            or entry["action"] == "reopen"
            and entry["to"] == "confirmed"
        }

    def _check_closure(self, item, event, new):
        name = person(event["by"])
        require(
            name not in self._involved(item),
            f"{item['id']} needs a different reviewer. This name confirmed, reopened "
            "or claimed the fix",
        )
        for key in sorted(self.ever_duplicates.get(item["id"], ())) if new else ():
            require(
                name not in self._involved(self.items[key]),
                f"{item['id']} needs a different reviewer. This name confirmed, "
                f"reopened or claimed the fix of {key}, which was marked as its duplicate",
            )
        known = {
            proof["reference"]
            for finding in item["occurrences"]
            for proof in finding["evidence"]
        } | {value for entry in item["history"] for value in entry["evidence"]}
        require(
            set(event["evidence"]) - known,
            f"{item['id']} needs an evidence reference not already recorded on it",
        )
