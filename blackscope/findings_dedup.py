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
        else ("without location", finding["description"], *_detail(finding))
    )
    return (*_origin(finding), finding["rule"], finding["component"], *where)


def _detail(finding):
    """What else told results without a location apart, if the source gave any."""
    return (finding["detail"],) if finding.get("detail") else ()


def _spot(finding):
    """Where a result was seen. Its component name is not part of that."""
    place = finding["location"]
    if place is None:
        return ("without location", *_detail(finding))
    return place["uri"], place["base"], place["line"], place["column"]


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

    def coexists(self, item, finding):
        """Different places seen in one run are different results."""
        return any(
            sequence == self.sequence
            and other["run"] == finding["run"]
            and _spot(other) != _spot(finding)
            for sequence, _, other in self.members[item]
        )

    def by_key(self, finding, *, latest=False):
        if not _certain(finding):
            return None
        key = _key(finding)
        found = [
            item
            for item in sorted(self.keys.get(key, ()))
            if not self.coexists(item, finding)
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

    def by_print(self, finding, among=None):
        key = _key(finding)
        found = {
            item
            for value in _prints(finding)
            for item in self.prints.get(value, ())
            if (among is None or item in among)
            and not self.coexists(item, finding)
            and not any(
                other_key == key and _conflict(other, finding)
                for _, other_key, other in self.members[item]
            )
        }
        return found.pop() if len(found) == 1 else None

    def create(self, finding):
        """Hash shown text only, scoped so records cannot be linked by ID.

        Exports show the ID. What they do not show, such as fingerprints and the
        summary of ignored fields, stays out, or a guess could be checked with it.
        """
        identity = [self.record, *_key(finding | {"detail": None})]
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
            (index, self.by_print(finding), _spot(finding))
            for index, finding in pending()
        ]
        claims = defaultdict(set)
        for _, item, spot in matches:
            claims[item].add(spot)
        for index, item, _ in matches:
            if item and len(claims[item]) == 1:
                settle(index, item)
        created = set()
        for index, finding in pending():
            item = self.by_key(finding) or self.by_print(finding, created)
            if item is None:
                item = self.create(finding)
                created.add(item)
            settle(index, item)


class Relations:
    """Index every reason two items may repeat each other, file by file."""

    def __init__(self, items, distinct):
        self.items = items
        self.files, self.runs = defaultdict(int), defaultdict(int)
        self.keys, self.rules = defaultdict(set), defaultdict(set)
        self.buckets, self.doubtful = defaultdict(dict), defaultdict(set)
        self.across = defaultdict(lambda: defaultdict(set))
        self.links, self.origins = defaultdict(list), {}
        self.decided = defaultdict(set)
        self.target = {key: item["duplicate_of"] or key for key, item in items.items()}
        self.settled = {
            key
            for key, target in self.target.items()
            if items[target]["state"] in ("closed", "false-positive")
        }
        for number, group in enumerate(distinct):
            for item in group:
                self.decided[item].add(number)
        files, runs = {}, {}
        for key, item in items.items():
            for finding in item["occurrences"]:
                sequence = finding["sequence"]
                file = 1 << files.setdefault(sequence, len(files))
                run = (sequence, finding["run"])
                self.files[key] |= file
                self.runs[key] |= 1 << runs.setdefault(run, len(runs))
                self._index(key, finding, file)
        for bucket, members in self.buckets.items():
            for key in members:
                self.links[key].append(bucket)

    def _index(self, key, finding, file):
        origin, component = _origin(finding), finding["component"]
        place, unsure = _key(finding), finding["rule_uncertain"]
        self.keys[key].add(place)
        self.rules[key].add(finding["rule"])
        found = [("key", place)]
        if not _certain(finding):
            self.doubtful["key", place].add(key)
        for name, value, certain in finding["fingerprints"]:
            bucket = "print", (*origin, name, value)
            found.append(bucket)
            if unsure or not certain:
                self.doubtful[bucket].add(key)
        for name, value, _ in finding["partial_fingerprints"]:
            found.append(("partial", (*origin, finding["rule"], name, value)))
        if finding["format"] == "sarif" and finding["location"] is None:
            words = finding["rule"], component, finding["description"]
            found.append(("text", (*origin, *words)))
        if finding["source_id"] is not None:
            found.append(("id", (*origin, finding["source_id"])))
        if component is not None:
            topic = category(finding["category"]), component
            self.across[topic][origin].add(key)
            self.origins[key] = origin
            found.append(("across", topic))
            if finding["format"] == "sarif":
                found.append(("moved", (*origin, finding["rule"], component)))
            else:
                found.append(("topic", (*origin, *topic)))
                found += [
                    ("evidence", (*origin, *topic, proof["reference"]))
                    for proof in finding["evidence"]
                    if not proof["reference_malformed"]
                ]
        for bucket in found:
            members = self.buckets[bucket]
            members[key] = members.get(key, 0) | file

    def reason(self, bucket, first, second):
        """Say why one shared value makes this pair suspicious, if it does."""
        kind = bucket[0]
        if kind in ("key", "print"):
            if self.doubtful.get(bucket, set()) & {first, second}:
                return "redacted-match"
            if kind == "key":
                return "same-location-different-fingerprint"
            if self.rules[first] & self.rules[second]:
                return "same-fingerprint-different-location"
            return "same-fingerprint-different-rule"
        if kind == "partial":
            return "same-partial-fingerprint"
        if kind == "across":
            other = self.origins[first] != self.origins[second]
            return "same-category-and-component" if other else None
        if kind == "evidence":
            return "shared-evidence"
        if kind in ("id", "text"):
            if self.keys[first] & self.keys[second]:
                return None
            return "same-source-id" if kind == "id" else "same-message-without-location"
        if self.runs[first] & self.runs[second]:
            return None
        return (
            "same-rule-different-location"
            if kind == "moved"
            else "same-category-and-component"
        )

    def kept_apart(self, first, second):
        """True if some file lists both and nothing inside that file links them."""
        together = self.files[first] & self.files[second]
        if not together:
            return False
        for bucket in self.links[first]:
            members = self.buckets[bucket]
            shared = members[first] & members.get(second, 0)
            if shared & together and self.reason(bucket, first, second):
                together &= ~shared
        return bool(together)

    def candidates(self):
        """Yield each possible pair. Small groups go first so large ones cannot
        use up the work limit before them. None marks work without a result."""
        groups = [
            (len(members), bucket, members)
            for bucket, members in self.buckets.items()
            if len(members) > 1 and bucket[0] != "across"
        ]
        for _, bucket, members in sorted(groups, key=lambda group: group[0]):
            whole = bucket[0] in ("moved", "topic")
            for first, second in self._pairs(members, whole):
                reason = first and self.reason(bucket, first, second)
                yield (reason, first, second) if reason else None
        topics = [
            (sum(map(len, origins.values())), sorted(origins.items()))
            for origins in self.across.values()
            if len(origins) > 1
        ]
        for _, origins in sorted(topics, key=lambda topic: topic[0]):
            for index, (_, left) in enumerate(origins):
                for _, right in origins[index + 1 :]:
                    active = right - self.settled
                    for first in sorted(left if active else left - self.settled):
                        found = active if first in self.settled else right
                        for second in sorted(found):
                            yield "same-category-and-component", first, second

    def _pairs(self, members, together):
        """Skip whole groups that a person or, if asked, one run kept apart.

        Two closed or rejected items are never paired, so they cost no work.
        """
        active, settled = defaultdict(list), defaultdict(list)
        for item in sorted(members):
            if self.decided.get(item):
                group = "decided", frozenset(self.decided[item])
            elif together:
                group = "run", self.runs[item]
            else:
                group = "item", self.target[item]
            (settled if item in self.settled else active)[group].append(item)
        groups = [*active.items(), *settled.items()]
        for index, ((kind, mask), left) in enumerate(groups[: len(active)]):
            for (other, second_mask), right in groups[index + 1 :]:
                if kind == other != "item" and mask & second_mask:
                    yield None, None
                    continue
                for first in left:
                    for second in right:
                        yield first, second


def suspected(items, distinct):
    """List undecided pairs. Stop at a fixed amount of work and say so."""
    relations = Relations(items, distinct)
    decided = relations.decided
    reasons = defaultdict(set)
    truncated = False
    for step, found in enumerate(relations.candidates()):
        if step >= MAX_STEPS:
            truncated = True
            break
        if found is None:
            continue
        reason, *pair = found
        first, second = (items[key]["duplicate_of"] or key for key in pair)
        if (
            first == second
            or decided[pair[0]] & decided[pair[1]]
            or decided[first] & decided[second]
            or all(
                items[key]["state"] in ("closed", "false-positive")
                for key in (first, second)
            )
            or relations.kept_apart(*pair)
            or relations.kept_apart(first, second)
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
