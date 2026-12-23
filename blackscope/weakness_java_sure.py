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
from .weakness_java_gates import ROLE, Gates, let_in
from .weakness_java_routes import handlers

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

SAMPLES = re.compile(
    r"(?i)(?:(?!(?:src|com|org|net|io)/)[^/]+/)*(?:[\w-]*examples?|samples?|tutorials?)/"
)
SAMPLE = "This lies in a folder of examples. Does an app that you run use it?"
UNUSED = (
    "Nothing in this project seems to call this method. Does something else use it?"
)
RIGHTS = "Only people with a certain right seem to get here. May each of them do this?"
ADMINS = re.compile(
    r"(?i)admin|super_?user|staff|(?<![a-z])(?:root|system|sys)(?![a-z])"
)
MAX_SEEN = 400  # methods that are looked at on the way back from one place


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


class Reach:
    """Who gets to a place, as far as the names of methods tell."""

    def __init__(self, project):
        from .weakness_java import classes
        from .weakness_java_access import NAME

        self.space = classes(project)
        self.routes = {one.unit.id: one for one in handlers(self.space)}
        files = project.facts(NAME).items()
        self.gates = Gates(f for path, f in files if not project.is_test(path))
        self.known, self.shapes = None, {}
        for path, facts in self.space.files.items():
            for shape in facts.classes.values():
                for numbers in shape.methods.values():
                    self.shapes.update({(path, n): shape for n in numbers})

    def callers(self, name):
        """Methods that name this one. Most results begin at a route and need none."""
        if self.known is None:
            self.known = {}
            self.note()
        return self.known.get(name, set())

    def note(self):
        for facts in self.space.files.values():
            for unit in facts.units:
                for site in unit.sites:
                    for value in (site.func, *(value for value, _ in site.args)):
                        for _, base, names, *_ in value:
                            last = names[-1] if names else base[1]
                            if names or base[0] == "name":
                                name = str(last).removesuffix("()").rpartition(".")[2]
                                self.known.setdefault(name, set()).add(unit.id)

    def beside(self, path, line):
        """The methods that begin last before a line. Several can begin in one line."""
        facts = self.space.files.get(path)
        keys = [
            unit.id
            for unit in (facts.units if facts else ())
            if unit.id in self.shapes and (unit.line or 1) <= line
        ]
        last = max((facts.units[key[1]].line or 1 for key in keys), default=0)
        return {key for key in keys if (facts.units[key[1]].line or 1) == last}

    def lives(self, key, called):
        """Whether something else than a call of the project can start a method."""
        if key not in self.shapes:
            return True  # code outside methods, or in a lambda
        unit, shape = self.space.files[key[0]].units[key[1]], self.shapes[key]
        name = unit.name.rpartition(".")[2]
        marks = {name for name, _ in unit.notes} - {"Deprecated", "SuppressWarnings"}
        return bool(marks or shape.bases and not called) or name in ("main", "<init>")

    def question(self, one):
        first = one.steps[0] if one.steps else one
        if any(SAMPLES.match(step.path) for step in (one, *one.steps)):
            return SAMPLE
        seen = self.beside(first.path, first.line or 1)
        waiting, routes, lives = [*seen], [], not seen
        while waiting and len(seen) < MAX_SEEN:
            key = waiting.pop()
            if key in self.routes:
                routes.append(self.routes[key])
                continue
            name = self.space.files[key[0]].units[key[1]].name.rpartition(".")[2]
            called = self.callers(name) - {key} if key in self.shapes else set()
            lives |= self.lives(key, called)
            waiting += called - seen
            seen |= called
        if waiting:
            return None
        if lives or not all(map(self.special, routes)):
            return None
        return RIGHTS if routes else UNUSED

    def special(self, route):
        """Whether every role that gets there is an administrator."""
        from .weakness_java_access import marked

        for marks in (route.marks, route.above):
            said = marked(marks)
            if said is not None:
                return said == ROLE and any(
                    self.staff(name, values)
                    for name, values in marks
                    if marked([(name, values)]) == ROLE
                )
        gate, _ = self.gates.ask(route.method, route.pattern)
        roles = self.gates.roles(route.method, route.pattern)
        return gate == ROLE and bool(roles) and all(map(is_admin, roles))

    @staticmethod
    def staff(name, values):
        """Whether an annotation lets in nobody but administrators."""
        texts = [t for key, some in values.items() if key != "logical" for t in some]
        texts = [None if isinstance(t, bool) else t for t in texts]
        roles = [role for text in texts for role in let_in(text)]
        return all(map(is_admin, roles or [name.rpartition(".")[2]]))


def is_admin(role):
    return role is not None and ADMINS.search(role) is not None


def proven(project, found):
    """What only examples, unused methods or administrators reach is a question."""
    reach = None
    for one in found:
        if one.certainty == FOUND:
            reach = reach or Reach(project)
            if question := reach.question(one):
                one = replace(one, certainty=CHECK, question=question)
        yield one


__all__ = ["proven", "settle"]
