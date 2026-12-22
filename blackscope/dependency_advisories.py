"""Published advisories for packages: make a short copy, and look versions up in it.

A short copy comes from one public OSV export. It holds IDs, numbers and version ranges,
and none of the text that people wrote into an advisory. Nothing here uses the network.
"""

import json
import os
import re
from datetime import datetime

from . import stopping
from .dependency_versions import inside, order
from .policy import Denied, require
from .storage import commit, locked, regular, store, trusted

FOLDER = "advisories"
SCHEMA = "blackscope-advisories/2"
ECOSYSTEMS = ("npm", "PyPI", "Go", "Maven")
CRITICAL, HIGH, MODERATE, LOW = "critical", "high", "moderate", "low"
MALICIOUS, UNRATED = "malicious", "unrated"
LEVELS = (MALICIOUS, CRITICAL, HIGH, MODERATE, UNRATED, LOW)
ID = re.compile(r"[A-Z][A-Z0-9]{1,9}-[A-Za-z0-9-]{1,60}")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
CWE = re.compile(r"CWE-([0-9]{1,5})")
BOUND = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_~-]{0,100}")
NAME = re.compile(r"[@A-Za-z0-9][A-Za-z0-9._~/:-]{0,300}")
TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z"
)
# Why it is not sure that an advisory is about a version.
UNSURE, DISPUTED = "unsure", "disputed"
UNUSABLE = "The advisory file cannot be used"
MAX_ENTRY = 64 * 1024 * 1024
MAX_ENTRIES = 2_000_000
MAX_UNPACKED = 8 * 1024 * 1024 * 1024
MAX_COPY = 512 * 1024 * 1024
# Ranges looked at for one ecosystem of a project. Large real projects need far fewer.
MAX_COMPARED = 5_000_000
STORED, DEFLATED = 0, 8


# --- Make the short copy --------------------------------------------------------------


def _intervals(ecosystem, events):
    """[introduced, fixed, last affected] for each stretch of affected versions.

    A stretch that ends at a limit has the limit as a fourth part: nothing is repaired
    there, the advisory only does not speak of later versions.
    """
    changes, kinds = [], ("fixed", "limit", "introduced", "last_affected")
    for event in events:
        for kind, version in event.items():
            if kind not in kinds or (kind, version) == ("limit", "*"):
                continue
            if not BOUND.fullmatch(version):
                return []
            first = kind == "introduced" and version == "0"
            place = order(ecosystem, version)
            if place is None and not first:
                return []
            changes.append((not first, place, kinds.index(kind), version))
    result, start = [], None
    changes = [c for c in changes if not c[0]] + sorted(c for c in changes if c[0])
    for _, _, rank, version in changes:
        if kinds[rank] == "introduced":
            start = version if start is None else start
        elif start is not None:
            ends = {
                "fixed": [version, None],
                "last_affected": [None, version],
                "limit": [None, None, version],
            }
            result.append([start, *ends[kinds[rank]]])
            start = None
    if start is not None:
        result.append([start, None, None])
    return result


def _level(advisory):
    if advisory["id"].startswith("MAL-"):
        return MALICIOUS
    own = advisory.get("database_specific", {})
    if "CWE-506" in own.get("cwe_ids", ()):
        return MALICIOUS
    word = str(own.get("severity", "")).lower()
    return word if word in (CRITICAL, HIGH, MODERATE, LOW) else UNRATED


def _affected(ecosystem, entry):
    """(intervals, single versions, unsure) of one package in one advisory."""
    # Go writes a range here that no go.mod can be compared with, when a project's tags
    # are no Go versions. The usual range then says "every version".
    unsure = bool(entry.get("ecosystem_specific", {}).get("custom_ranges"))
    intervals = []
    for part in entry.get("ranges", ()):
        if part["type"] != "GIT":
            intervals += _intervals(ecosystem, part["events"])
    versions = sorted(
        version
        for version in set(entry.get("versions", ()))
        if BOUND.fullmatch(version)
        and not any(inside(ecosystem, version, interval) for interval in intervals)
    )
    return intervals, versions, unsure


def _rank(ecosystem, record):
    """Whose ranges to believe when several databases describe one issue."""
    source = record["id"].partition("-")[0]
    if ecosystem == "Go" and source == "GO":
        return 3 if record["unsure"] else 0 if record["reviewed"] else 2
    return {"GHSA": 1}.get(source, 2)


def _merged(ecosystem, records):
    """One record for each issue: [ID, CVE, level, weaknesses, ranges, versions, unsure,
    ranges and versions that only another database gives].

    GitHub rates advisories and names the weakness. Its ID is kept if there is one.
    """
    records.sort(key=lambda r: (not r["id"].startswith("GHSA-"), r["id"]))
    groups, known = [], {}
    for record in records:
        names = {record["id"], *record["aliases"]}
        group = next((known[name] for name in sorted(names) if name in known), None)
        if group is None or record["id"].startswith("GHSA-"):
            group = []
            groups.append(group)
        group.append(record)
        for name in names:
            known.setdefault(name, group)
    result = []
    for group in groups:
        chosen = min(group, key=lambda r: _rank(ecosystem, r))
        cves = [name for r in group for name in r["aliases"] if CVE.fullmatch(name)]
        level = min((r["level"] for r in group), key=LEVELS.index)
        rated = [r["level"] for r in group if r["level"] != UNRATED]
        others = [r for r in group if r is not chosen and not r["unsure"]]
        ranges = [i for r in others for i in r["intervals"]]
        ranges = [i for i in ranges if i not in chosen["intervals"]]
        result.append(
            [
                group[0]["id"],
                min(cves, default=None),
                level if rated else UNRATED,
                sorted({number for r in group for number in r["weaknesses"]}),
                chosen["intervals"],
                chosen["versions"],
                chosen["unsure"],
                ranges,
                sorted(
                    version
                    for version in {v for r in others for v in r["versions"]}
                    if version not in chosen["versions"]
                    and not any(
                        inside(ecosystem, version, interval)
                        for interval in (*chosen["intervals"], *ranges)
                    )
                ),
            ]
        )
    return sorted(result)


def normal(ecosystem, name):
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def _read(archive, entry):
    if entry.file_size > MAX_ENTRY:
        raise Denied(UNUSABLE)
    advisory = json.loads(archive.read(entry))
    if not TIME.fullmatch(advisory["modified"]) or not ID.fullmatch(advisory["id"]):
        raise Denied(UNUSABLE)
    return advisory


def convert(ecosystem, archive, progress=lambda text: None):
    """Return ({package: records}, time of the newest change) from an OSV export."""
    packages, newest = {}, ""
    entries = archive.infolist()
    if (
        len(entries) > MAX_ENTRIES
        or sum(entry.file_size for entry in entries) > MAX_UNPACKED
        or any(entry.compress_type not in (STORED, DEFLATED) for entry in entries)
    ):
        raise Denied(UNUSABLE)
    for count, entry in enumerate(entries, 1):
        stopping.check()
        if count % 50_000 == 0:
            progress(f"Read {count} of {len(entries)} advisories")
        advisory = _read(archive, entry)
        newest = max(newest, advisory["modified"][:19] + "Z")
        if "withdrawn" in advisory:
            continue
        own = advisory.get("database_specific", {})
        found = {}
        for part in advisory.get("affected", ()):
            package = part.get("package", {})
            if package.get("ecosystem") != ecosystem:
                continue
            if not NAME.fullmatch(package["name"]):
                continue
            intervals, versions, unsure = _affected(ecosystem, part)
            record = found.setdefault(
                normal(ecosystem, package["name"]),
                {
                    "id": advisory["id"],
                    "aliases": [a for a in advisory.get("aliases", ()) if ID.match(a)],
                    "level": _level(advisory),
                    "weaknesses": [
                        int(match[1])
                        for match in map(CWE.fullmatch, own.get("cwe_ids", ()))
                        if match
                    ],
                    "reviewed": own.get("review_status") == "REVIEWED",
                    "intervals": [],
                    "versions": [],
                    "unsure": False,
                },
            )
            record["intervals"] += [
                i for i in intervals if i not in record["intervals"]
            ]
            record["versions"] = sorted({*record["versions"], *versions})
            record["unsure"] |= unsure
        for name, record in found.items():
            if record["intervals"] or record["versions"]:
                packages.setdefault(name, []).append(record)
    if not packages:
        raise Denied(UNUSABLE)
    return {n: _merged(ecosystem, r) for n, r in packages.items()}, newest


def _line(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True) + "\n"


def compose(ecosystem, archive, progress=lambda text: None):
    """The short copy of one export as text, one package on each line."""
    try:
        packages, newest = convert(ecosystem, archive, progress)
    except (KeyError, TypeError, AttributeError, ValueError, RecursionError):
        raise Denied(UNUSABLE) from None
    about = {"schema": SCHEMA, "ecosystem": ecosystem, "newest": newest}
    about["packages"] = len(packages)
    return _line(about) + "".join(
        _line([name, packages[name]]) for name in sorted(packages)
    )


# --- Look versions up -----------------------------------------------------------------


def place(ecosystem):
    """Where the short copy of one ecosystem is kept."""
    return store() / FOLDER / f"{ecosystem.lower()}.jsonl"


def _opened(ecosystem):
    path = place(ecosystem)
    trusted(path.parent)
    return regular(path, private=True, limit=MAX_COPY)


def _about(ecosystem, stream):
    about = json.loads(stream.readline(4096))
    if (about["schema"], about["ecosystem"]) != (SCHEMA, ecosystem):
        raise ValueError
    datetime.fromisoformat(about["newest"])
    return about


def dates():
    """{ecosystem: time of its newest advisory} for each copy that can be used."""
    result = {}
    for ecosystem in ECOSYSTEMS:
        try:
            with _opened(ecosystem) as stream:
                result[ecosystem] = _about(ecosystem, stream)["newest"]
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return result


class TooMuch(Exception):
    """Comparing all versions of the project would take too long."""


class Advisories:
    """The advisories of one ecosystem for the packages that were asked for."""

    def __init__(self, ecosystem, wanted):
        """Raises FileNotFoundError if there is no copy."""
        self.ecosystem, self.found, self.left = ecosystem, {}, MAX_COMPARED
        starts = {_line([name])[:-2].encode() for name in wanted}
        try:
            with _opened(ecosystem) as stream:
                self.newest = _about(ecosystem, stream)["newest"]
                for line in stream:
                    if line[: line.find(b'",') + 1] in starts:
                        name, records = json.loads(line)
                        self.found[name] = records
        except (ValueError, KeyError, TypeError):
            raise Denied("The kept advisories were changed") from None

    def matching(self, name, version):
        """[(record, repaired version or None, doubt)] for each advisory on this version.

        doubt is None, UNSURE or DISPUTED. Each database gives ranges of its own.
        """
        hits = []
        for record in self.found.get(name, ()):
            self.left -= 1 + len(record[4]) + len(record[7])
            if self.left < 0:
                raise TooMuch
            doubt = UNSURE if record[6] else None
            hit = [i for i in record[4] if inside(self.ecosystem, version, i)]
            if not hit and version not in record[5]:
                hit = [i for i in record[7] if inside(self.ecosystem, version, i)]
                doubt = DISPUTED
                if not hit and version not in record[8]:
                    continue
            fixes = [interval[1] for interval in hit] or [None]
            fixed = None if None in fixes else self._last(fixes)
            hits.append((record, fixed, doubt))
        return hits

    def _last(self, versions):
        return max(versions, key=lambda version: order(self.ecosystem, version))

    def repaired(self, name, version):
        """The lowest version known to be outside every range, going up from this one.

        A named repair can itself have a later weakness, so it is looked up again.
        """
        for _ in range(100):
            hits = self.matching(name, version)
            if not hits:
                return version
            # A version that is only disputed must not hide the repair of a sure one. The
            # repair is looked up again, so one with a known advisory is never named.
            sure = any(doubt is None for _, _, doubt in hits)
            fixes = [f for _, f, doubt in hits if f or not sure or doubt != DISPUTED]
            if None in fixes:
                return None
            version = self._last(fixes)
        return None


def keep(ecosystem, text):
    """Replace the kept copy. It is complete or not there at all."""
    require(len(text) <= MAX_COPY, UNUSABLE)
    folder = store(create=True) / FOLDER
    folder.mkdir(mode=0o700, exist_ok=True)
    trusted(folder)
    name = os.path.basename(place(ecosystem))
    try:
        with locked(folder, exclusive=True):
            commit(folder, name, text.encode(), "advisories.partial")
    except BlockingIOError:
        raise Denied("Another advisory update is running") from None
