"""Exact matches collapse on import. Everything weaker is proposed to a person."""

import re
from collections import defaultdict

from .policy import digest

MAX_PAIRS = 10000
MAX_STEPS = 200000


def category(value):
    return re.sub(r"[\s_-]+", "", value.casefold())


def _origin(finding):
    return finding["format"], finding["source"]


def _key(finding):
    """Everything that must be equal for a match that is not a fingerprint."""
    if finding["format"] == "blackscope":
        return (
            *_origin(finding),
            finding["source_id"],
            category(finding["category"]),
            finding["component"],
        )
    place = finding["location"]
    where = (
        (place["uri"], place["base"], place["line"], place["column"])
        if place
        else ("without location", finding["description"])
    )
    return (*_origin(finding), finding["rule"], finding["component"], *where)


def _prints(finding):
    if finding["rule_uncertain"]:
        return []
    return [
        (*_origin(finding), finding["rule"], name, value)
        for name, value, certain in finding["fingerprints"]
        if certain
    ]


def _conflict(first, second):
    values = {name: value for name, value, _ in first["fingerprints"]}
    return any(
        values.get(name, value) != value for name, value, _ in second["fingerprints"]
    )


def _certain(finding):
    return not (finding["rule_uncertain"] or finding["place_uncertain"])


class Matcher:
    """Assign one import's findings to items without depending on their order."""

    def __init__(self, record, items, sequence):
        self.record, self.sequence = record, sequence
        self.members = {}
        self.keys, self.prints = defaultdict(set), defaultdict(set)
        for key, item in items.items():
            self.members[key] = []
            for occurrence in item["occurrences"]:
                self.add(key, occurrence, occurrence["sequence"])

    def add(self, item, finding, sequence):
        key = _key(finding)
        self.members.setdefault(item, []).append((sequence, key, finding))
        if _certain(finding):
            self.keys[key].add(item)
        for value in _prints(finding):
            self.prints[value].add(item)

    def coexists(self, item, finding, key):
        """Different places seen in one run are different results."""
        return any(
            sequence == self.sequence
            and other["run"] == finding["run"]
            and other_key != key
            for sequence, other_key, other in self.members[item]
        )

    def by_key(self, finding, *, latest=False):
        if not _certain(finding):
            return None
        key = _key(finding)
        found = [
            item
            for item in sorted(self.keys.get(key, ()))
            if not self.coexists(item, finding, key)
            and not (latest and self.members[item][-1][1] != key)
            and not any(
                other_key == key and _conflict(other, finding)
                for _, other_key, other in self.members[item]
            )
        ]
        if len(found) > 1:
            found = [
                item
                for item in found
                if any(
                    other_key == key
                    and other["fingerprints"] == finding["fingerprints"]
                    for _, other_key, other in self.members[item]
                )
            ]
        return found[0] if len(found) == 1 else None

    def by_print(self, finding):
        key = _key(finding)
        found = {
            item
            for value in _prints(finding)
            for item in self.prints.get(value, ())
            if not self.coexists(item, finding, key)
            and not any(
                other_key == key and _conflict(other, finding)
                for _, other_key, other in self.members[item]
            )
        }
        return found.pop() if len(found) == 1 else None

    def create(self, finding):
        """Hash sanitized values only, scoped so records cannot be linked by ID."""
        identity = [self.record, *_key(finding), finding["fingerprints"]]
        key = "F-" + digest(identity)[:16]
        if (
            key in self.members
            or not _certain(finding)
            or not all(entry[2] for entry in finding["fingerprints"])
        ):
            key = "F-" + digest([identity, self.sequence, finding["position"]])[:16]
        return key

    def assign(self, findings):
        """Work run by run. Two results of one run never compete for one item."""
        result = [None] * len(findings)
        for run in sorted({finding["run"] for finding in findings}):
            self._run(findings, result, run)
        return result

    def _run(self, findings, result, run):
        def pending():
            return [
                (index, finding)
                for index, finding in enumerate(findings)
                if finding["run"] == run and result[index] is None
            ]

        def settle(index, item):
            result[index] = item
            self.add(item, findings[index], self.sequence)

        for latest in (True, False):
            for index, finding in pending():
                if item := self.by_key(finding, latest=latest):
                    settle(index, item)
        matches = [
            (index, self.by_print(finding), _key(finding))
            for index, finding in pending()
        ]
        claims = defaultdict(set)
        for _, item, key in matches:
            claims[item].add(key)
        for index, item, _ in matches:
            if item and len(claims[item]) == 1:
                settle(index, item)
        for index, finding in pending():
            settle(index, self.by_key(finding) or self.create(finding))


def _apart(items, masks):
    """Pairs never seen together in one run. Skip whole groups that were."""
    groups = defaultdict(list)
    for item in sorted(items):
        groups[masks[item]].append(item)
    groups = list(groups.items())
    for index, (mask, first) in enumerate(groups):
        for other, second in groups[index + 1 :]:
            if mask & other:
                yield None
            else:
                yield from ((a, b) for a in first for b in second)


def _every(items):
    ordered = sorted(items)
    for index, first in enumerate(ordered):
        for second in ordered[index + 1 :]:
            yield first, second


def _between(origins):
    ordered = sorted(origins.items())
    for index, (_, first) in enumerate(ordered):
        for _, second in ordered[index + 1 :]:
            yield from ((a, b) for a in sorted(first) for b in sorted(second) if a != b)


def _candidates(items):
    masks, scopes, keys, rules = {}, {}, defaultdict(set), defaultdict(set)
    doubtful = defaultdict(set)
    exact, prints, partial, source_ids = (defaultdict(set) for _ in range(4))
    moved, native, shared = (defaultdict(set) for _ in range(3))
    across = defaultdict(lambda: defaultdict(set))
    for key, item in items.items():
        mask = 0
        for finding in item["occurrences"]:
            scope = finding["sequence"], finding["run"]
            mask |= 1 << scopes.setdefault(scope, len(scopes))
            origin, component = _origin(finding), finding["component"]
            place = _key(finding)
            exact[place].add(key)
            keys[key].add(place)
            rules[key].add(finding["rule"])
            if not _certain(finding):
                doubtful[place].add(key)
            for name, value, certain in finding["fingerprints"]:
                bucket = (*origin, name, value)
                prints[bucket].add(key)
                if not certain or finding["rule_uncertain"]:
                    doubtful[bucket].add(key)
            for name, value, _ in finding["partial_fingerprints"]:
                partial[*origin, finding["rule"], name, value].add(key)
            if finding["source_id"] is not None:
                source_ids[*origin, finding["source_id"]].add(key)
            if component is None:
                continue
            topic = category(finding["category"]), component
            across[topic][origin].add(key)
            if finding["format"] == "sarif":
                moved[*origin, finding["rule"], component].add(key)
                continue
            native[*origin, *topic].add(key)
            for proof in finding["evidence"]:
                if not proof["reference_malformed"]:
                    shared[*origin, *topic, proof["reference"]].add(key)
        masks[key] = mask
    for buckets, same in ((exact, True), (prints, False)):
        for name, bucket in buckets.items():
            for first, second in _every(bucket):
                if first in doubtful[name] or second in doubtful[name]:
                    reason = "redacted-match"
                elif same:
                    reason = "same-location-different-fingerprint"
                elif rules[first] & rules[second]:
                    reason = "same-fingerprint-different-location"
                else:
                    reason = "same-fingerprint-different-rule"
                yield reason, (first, second)
    for bucket in source_ids.values():
        for first, second in _every(bucket):
            apart = keys[first].isdisjoint(keys[second])
            yield "same-source-id", (first, second) if apart else None
    for reason, buckets, pairs in (
        ("shared-evidence", shared, _every),
        ("same-partial-fingerprint", partial, _every),
        ("same-rule-different-location", moved, lambda b: _apart(b, masks)),
        ("same-category-and-component", native, lambda b: _apart(b, masks)),
        ("same-category-and-component", across, _between),
    ):
        for bucket in buckets.values():
            if len(bucket) > 1:
                for pair in pairs(bucket):
                    yield reason, pair


def suspected(items, distinct):
    """List undecided pairs. Stop at a fixed amount of work and say so."""
    decided = defaultdict(set)
    for number, group in enumerate(distinct):
        for item in group:
            decided[item].add(number)
    reasons = defaultdict(set)
    truncated = False
    for step, (reason, pair) in enumerate(_candidates(items)):
        if step >= MAX_STEPS:
            truncated = True
            break
        if pair is None:
            continue
        first, second = (items[key]["duplicate_of"] or key for key in pair)
        if (
            first == second
            or decided[pair[0]] & decided[pair[1]]
            or decided[first] & decided[second]
            or all(
                items[key]["state"] in ("closed", "false-positive")
                for key in (first, second)
            )
        ):
            continue
        result = (min(first, second), max(first, second))
        if result not in reasons and len(reasons) >= MAX_PAIRS:
            truncated = True
            break
        reasons[result].add(reason)
    pairs = [
        {"items": list(pair), "reasons": sorted(found)}
        for pair, found in sorted(reasons.items())
    ]
    return pairs, truncated
