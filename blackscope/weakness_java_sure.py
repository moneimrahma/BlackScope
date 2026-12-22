"""Which results of the Java flow are sure enough to be told as found.

The flow shows that input arrives. Whether something on the way stops it, only shows if
the whole way was understood. If a method on the way asks a helper of the project, compares
a secret or could not be read in full, a person has to look, so the result is a question.
"""

import re
from bisect import bisect_right
from dataclasses import replace
from math import inf

from .weakness import CHECK, FOUND
from .weakness_flow import PARTNER

LONG = 10  # steps, from which on not all of them are kept
HELPER = re.compile(
    r"(?i)(?:check|valid|verif|ensure|saniti|assert|guard|deny|reject|refuse|forbid|"
    r"is_?(?:safe|valid|legal|illegal|allow|trust|permit|pass|black|white|inner|internal)|"
    r"\w+(?:filter|check|valid|validate|verify|guard|sanitizer?)$|escape|clean|purify|"
    r"\w*(?:white|black|allow|deny|block)_?list)"
)
# They look at whether something is there, not at what it is.
THERE = re.compile(
    r"(?i)\w*(?:null|empty|blank|exists?|present|size|length|instance\w*|state|positive)"
    r"|filter|clean|cleanup|clear|escape"
)
COMPARES = frozenset("equals equalsIgnoreCase isEqual matches compare".split())
SECRET = re.compile(r"(?i)token|secret|signature|hmac|api_?key|password|\bsign\b")
HELPED = "A helper looks at something on this way first. Does it stop harmful input?"
UNREAD = "A file on this way could not be read in full. Does something there stop harmful input?"
FAR = "This is a long way through the project. Does something on it stop harmful input?"


class Ways:
    """The methods that the steps of a result lie in."""

    def __init__(self, project, flow):
        self.project, self.files, self.units = project, {}, flow.units
        self.looks = {}  # {method: first lines where it looks at something}
        self.outer = {
            inner: unit
            for unit, some in flow.calls.inner.items()
            for inner in some
            if inner != unit
        }
        for unit in self.units.values():
            if unit.id[1]:
                self.files.setdefault(unit.id[0], []).append((unit.line or 1, unit))
        for rows in self.files.values():
            rows.sort(key=lambda row: (row[0], row[1].id))
        self.lines = {
            path: [row[0] for row in rows] for path, rows in self.files.items()
        }

    def around(self, path, line):
        """The innermost method that begins before a line, and those around it."""
        rows = self.files.get(path, ())
        place = bisect_right(self.lines.get(path, ()), line)
        found = []
        if place:
            unit = rows[place - 1][1]
            while unit is not None and unit.id[1] and len(found) < 8:
                found.append(unit)
                unit = self.units.get(self.outer.get(unit.id))
        return found

    def of(self, steps):
        """{method: the last line in it that the input passes}, the last method last"""
        found = {}
        for step in steps:
            for unit in self.around(step.path, step.line):
                found[unit.id] = max(found.pop(unit.id, 0), step.line)
        return found

    def question(self, one):
        if any(step.path in self.project.parts for step in one.steps):
            return UNREAD
        asked = None
        for key, line in self.of(one.steps).items():
            if key not in self.looks:
                self.looks[key] = self.first(self.units[key])
            compares, helps = self.looks[key]
            if compares <= line:
                return PARTNER
            if helps <= line:
                asked = HELPED
        return asked or (FAR if len(one.steps) >= LONG else None)

    def first(self, unit):
        """The first lines where a method compares a secret and where it asks a helper."""
        compares = helps = inf
        for site in unit.sites:
            if site.kind != "call" or not site.args:
                continue
            words = [*self.names(site.func)]
            last = words[-1] if words else ""
            if last in COMPARES:
                values = [site.func, *(value for value, _ in site.args)]
                if any(SECRET.search(w) for v in values for w in self.names(v)):
                    compares = min(compares, site.line)
            elif HELPER.match(last) and not THERE.fullmatch(last):
                helps = min(helps, site.line)
        return compares, helps

    def names(self, value, deep=0):
        """The words that are written in a value, the last of a name with dots last."""
        for _, base, path, *_ in value:
            if base[0] == "name":
                yield from str(base[1]).split(".")
            elif base[0] == "var":
                yield str(base[2])
            elif base[0] == "param":
                yield str(self.units[base[1]].params[base[2]])
            elif base[0] == "call" and deep < 3:
                site = self.units[base[1]].sites[base[2]]
                yield from self.names(site.func, deep + 1)
            yield from map(str, path)


def settle(project, flow, found):
    ways = Ways(project, flow)
    for one in found:
        if one.certainty == FOUND and one.steps:
            question = ways.question(one)
            if question:
                one = replace(one, certainty=CHECK, question=question)
        yield one


__all__ = ["settle"]
