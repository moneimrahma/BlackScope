"""What runs before the handler of a JavaScript route, and what it does to the request.

router.post("/a", signedIn, validate(schema), create) runs three functions on one
request. The second may refuse it or write a cleaned body into it, so the handler sees
other input than the visitor sent.
"""

import re

from .weakness_javascript_rules import ROUTED, TEXT
from .weakness_units import (
    ASKED,
    DOUBT,
    EVERY,
    GOES,
    INSIDE,
    NOTHING,
    SEEN,
    STOPS,
    read,
)

ALWAYS = frozenset(("*", TEXT))
PARTS = ("body", "query", "params")
MAX_STEPS = 60
WORDS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+")
ADMINS = frozenset("admin admins administrator superadmin superuser staff".split())
GATES = frozenset(
    "require required requires is only role roles permission permissions check ensure "
    "verify must allow allowed allows authorize authorise authorized auth authenticate "
    "restrict guard protect protected has access middleware".split()
)
OTHERWISE = frozenset("deny no non not log without except skip exclude notify".split())
MAX_BEFORE = 24
# Names of functions that may refuse a request because of what it holds.
CHECKING = re.compile(
    r"(?i)valid|sanit|schema|celebrate|joi\b|zod|clean|escape|verif\w*(?:body|input)|"
    r"parse(?:body|input)|check(?:body|input|param|quer|field|request|data)|dto"
)
# These look at a request only to write it down or to answer.
QUIET = re.compile(
    r"(?i)^(?:log|info|debug|warn|error|trace|json|send|stringify|next)$"
)


PARSES = re.compile(r"(?:safe)?parse(?:Async)?|spa|cast|assert|attempt")
KNOWN = "known"  # a label for a field that a schema describes
WROTE = "wrote"  # for one that middleware set, so what held before is over


class Routes:
    def __init__(self, flow):
        self.flow = flow
        # {unit of a handler: [(router, what runs before it), for each route]}
        self.found = {}
        self.mounts = {}  # {router: what runs before its routes}
        self.files = {}  # {file: what runs before all of its routes}
        self.touched = {}
        self.known = {}
        self.collect()

    # Functions behind a value, as far as it is written down

    def ends(self, owner, item):
        """(unit, item) for each function or call that an argument stands for."""
        key = owner.id, item[1], item[2]
        if key not in self.known:
            self.known[key] = [*self.behind(owner, item, set())]
        return self.known[key]

    def behind(self, owner, item, seen):
        _, base, path, *_ = item
        key = owner.id, base, path
        if key in seen or len(seen) > MAX_STEPS:
            return
        seen.add(key)
        flow = self.flow
        if base[0] == "unit" or base[0] in ("param", "input"):
            yield owner, item
        elif base[0] == "var":
            maker = flow.units[base[1]]
            yield from self.parts(maker, maker.vars.get(base[2], ()), path, seen)
        elif base[0] == "name" and isinstance(base[1], str):
            target = flow.resolve(owner, ".".join((base[1], *path)))
            facts = target and target.path and flow.files.get(target.path)
            if not facts:
                yield owner, item
                return
            yield from self.member(facts, target.name, seen)
        elif base[0] == "call" and base[1] in flow.units:
            site = flow.units[base[1]].sites[base[2]]
            path_ = self.required(owner, site)
            if path_ is not None:
                yield from self.member(flow.files[path_], ".".join(path), seen)
            else:
                made = self.method(owner, site, path)
                yield owner, made or item

    def parts(self, owner, values, path, seen):
        for key in path:
            values = read(values, key)
        for one in sorted(values, key=repr):
            if len(one[0]) < 2:  # also the entries of a list
                yield from self.behind(owner, one, seen)

    def member(self, facts, name, seen):
        """What a file gives under this name."""
        first = facts.units[0]
        if name in facts.names:
            yield first, ((), ("unit", (first.id[0], facts.names[name])), ())
            return
        head, *rest = name.split(".") if name else [""]
        if head and head in first.vars:
            yield from self.parts(first, first.vars[head], rest, seen)
            return
        for outer, path in (("module", ("exports", head)), ("exports", (head,))):
            path = tuple(key for key in (*path, *rest) if key and key != "default")
            values = first.vars.get(outer, ())
            for key in path:
                values = read(values, key)
            values = [e for e in values if e[1] not in (("name", outer),)]
            if values:
                yield from self.parts(first, values, (), seen)
                return

    def required(self, owner, site):
        """The file that require("./a") names."""
        if not any(e[1] == ("name", "require") and not e[2] for e in site.func):
            return None
        for value, _ in site.args[:1]:
            for _, base, *_ in value:
                if base[0] == "const" and isinstance(base[1], str):
                    path = self.flow.project.names.locate(owner.id[0], base[1])
                    return path if path in self.flow.files else None
        return None

    def method(self, owner, site, path):
        """new Controller().create"""
        for _, base, inner, *_ in site.func:
            if base[0] != "name" or not path:
                continue
            target = self.flow.resolve(owner, ".".join((base[1], *inner)))
            facts = target and target.path and self.flow.files.get(target.path)
            number = facts and facts.names.get(f"{target.name}.{path[0]}")
            if number:
                return (), ("unit", (target.path, number)), ()
        return None

    def functions(self, owner, item, depth=0, seen=None):
        """The units that run for an argument, through wrappers around a handler."""
        seen = set() if seen is None else seen
        for maker, one in self.ends(owner, item):
            if (maker and maker.id, one[1:3]) in seen:
                continue
            seen.add((maker and maker.id, one[1:3]))
            if one[1][0] == "unit" and not one[2]:
                yield one[1][1]
            elif one[1][0] == "call" and depth < 3:
                site = self.flow.units[one[1][1]].sites[one[1][2]]
                values = [v for v, _ in site.args]
                if one[2] or site.name == "bind":
                    values = [self.flow.object(site)]
                for value in values:
                    for inner in sorted(value, key=repr):
                        yield from self.functions(maker, inner, depth + 1, seen)
                for made in self.made(maker, site):
                    yield made

    def made(self, owner, site):
        """validate(schema) gives a function that takes the request."""
        for one in sorted(site.func, key=repr):
            for _, end in self.ends(owner, one):
                if end[1][0] != "unit" or end[2]:
                    continue
                for back in self.flow.units[end[1][1]].returns:
                    if back[1][0] == "unit" and not back[0] and not back[2]:
                        yield back[1][1]
                    elif back[1][0] == "var":
                        maker = self.flow.units[back[1][1]]
                        for _, last in self.ends(maker, back):
                            if last[1][0] == "unit" and not last[2]:
                                yield last[1][1]

    # Routes

    def collect(self):
        handed = []
        for facts in self.flow.files.values():
            if facts.language not in ("javascript", "typescript"):
                continue
            for unit in facts.units:
                before = {}
                for site in unit.sites:
                    if site.name not in ROUTED or not site.args:
                        continue
                    chain = [
                        (unit, item)
                        for value, _ in site.args
                        for item in sorted(value, key=repr)
                        if item[1][0] in ("unit", "var", "name", "call")
                    ]
                    root = self.root(site)
                    earlier = before.setdefault(root, [])
                    if site.name == "use":
                        for place, one in enumerate(chain):
                            for path in self.routers(*one):
                                handed.append((path, (*earlier, *chain[:place])))
                            for inner in self.local(*one):
                                way = root, (*earlier, *chain[:place])
                                self.mounts.setdefault(inner, []).append(way)
                        everywhere = all(e[1][0] != "const" for e in site.args[0][0])
                        if everywhere and len(earlier) < MAX_BEFORE:
                            earlier += chain
                        continue
                    for place, one in enumerate(chain):
                        for key in self.functions(*one):
                            way = root, (*earlier, *chain[:place])
                            self.found.setdefault(key, []).append(way)
        for path, way in handed:
            self.files.setdefault(path, []).append(way)

    def root(self, site):
        """The router of router.get() and of router.route("/a").get().post()."""
        for _ in range(12):
            for _, base, path, *_ in sorted(site.func, key=repr):
                if base[0] != "call" or base[1] not in self.flow.units:
                    return base, path[:-1]
                inner = self.flow.units[base[1]].sites[base[2]]
                if inner.name != "route" and inner.name not in ROUTED:
                    return base, path[:-1]
                site = inner
                break
            else:
                return None
        return None

    def local(self, owner, item):
        """app.use("/users", users) with a router of the same file"""
        waiting = [item]
        if item[1][0] == "var":
            waiting = self.flow.units[item[1][1]].vars.get(item[1][2], ())
        for _, base, path, *_ in waiting:
            if base[0] == "call":
                yield base, path

    def routers(self, owner, item):
        """app.use("/users", users): the file in which that router gets its routes."""
        flow, (_, base, path, *_) = self.flow, item
        if base[0] == "name" and isinstance(base[1], str):
            target = flow.resolve(owner, ".".join((base[1], *path)))
            if target and target.path in flow.files and target.path != owner.id[0]:
                yield target.path
        elif base[0] == "call" and base[1] in flow.units:
            found = self.required(owner, flow.units[base[1]].sites[base[2]])
            if found:
                yield found

    def ways(self, unit):
        """What runs before this function, for each route that it answers."""
        while unit.id not in self.found and unit.outer:
            unit = self.flow.units[unit.outer]
        outside = self.files.get(unit.id[0]) or [()]
        found = []
        for root, own in self.found.get(unit.id, ()):
            for _, inner in self.mounts.get(root, [(None, ())])[:4]:
                found += [(*before, *inner, *own) for before in outside[:4]]
        return found

    def for_admins(self, owner, item):
        """True for requireAdmin and authorize("admin"), False for roles("user")"""
        _, base, path, *_ = item
        names, texts = [path[-1]] if path else [], []
        if base[0] == "call" and base[1] in self.flow.units and not path:
            site = self.flow.units[base[1]].sites[base[2]]
            for _, start, inner, *_ in site.func:
                names.append(inner[-1] if inner else self.called(start))
            for value, _ in site.args:
                texts += [str(e[1][1]) for e in value if e[1][0] == "const"]
                texts += [".".join(e[2]) for e in value if e[2]]
        elif not path:
            names.append(self.called(base))
        words = {word.lower() for name in names for word in WORDS.findall(name)}
        if words & OTHERWISE or not words & GATES:
            return None
        for text in texts:
            if not {word.lower() for word in WORDS.findall(text)} & ADMINS:
                return False
        return True if texts or words & ADMINS else None

    def called(self, base):
        if base[0] == "var":
            return base[2].partition("@")[0]
        return self.flow.units[base[1]].name if base[0] == "unit" else str(base[1])

    # What it does to the request

    def settled(self, unit, checks):
        """{full name of a field: rules for which it is safe when the handler runs}"""
        ways = self.ways(unit)[:MAX_BEFORE]
        if not ways and not any(site.name == "run" for site in unit.sites):
            return {}
        rows = [self.after(way, checks, unit) for way in ways or [()]]
        found = {}
        for name in {name for row in rows for name in row}:
            found[name] = frozenset.intersection(
                *(row.get(name, NOTHING) for row in rows)
            )
            if any(WROTE in row.get(name, ()) for row in rows):
                found[name] |= {WROTE}
        return found

    def after(self, way, checks, unit):
        """{full name of a field: rules} after these functions, when unit begins."""
        row, waiting = {}, {}

        def put(found):
            for name, labels, waits in found:
                if labels and isinstance(
                    labels, tuple
                ):  # if (!req.body.a) req.body.a = 1
                    given, kept = labels
                    labels = given & self.held(row, name).union(kept) | {WROTE}
                if WROTE in labels:
                    for table in (row, waiting):
                        for key in [*table]:
                            if key == name or key.startswith(name + "."):
                                del table[key]
                table = waiting if waits else row
                table[name] = table.get(name, NOTHING) | labels

        def judge(verdict, loose=()):
            for name, labels in waiting.items() if verdict else ():
                if verdict != STOPS or name in loose:
                    labels = frozenset((DOUBT,))
                row[name] = row.get(name, NOTHING) | labels
            if verdict:
                waiting.clear()

        for owner, item in way:
            for maker, end in self.ends(owner, item):
                put(self.does(maker, end, checks))
                if waiting:
                    judge(self.gate(maker, end))
        put(self.ran(unit, checks))
        while waiting and unit:
            used = [e[1:] for e in unit.valid if e[0] == "loose"]
            loose = {".".join(("~node.request", *place)) for place in used}
            judge(self.verdict(unit, INSIDE), loose)
            unit = unit.outer and unit.outer[1] and self.flow.units[unit.outer]
        return row

    @staticmethod
    def held(row, name):
        """What is known about a field and about what it is in."""
        found = NOTHING
        while "." in name:
            found |= row.get(name, NOTHING)
            if WROTE in found:
                break
            name = name.rpartition(".")[0]
        return found - {WROTE}

    def gate(self, owner, item):
        """Whether this function ends a request for which a check noted an error."""
        _, base, path, *_ = item
        keys = [base[1]] if base[0] == "unit" and not path else []
        if base[0] == "call" and base[1] in self.flow.units:
            keys = self.made(owner, self.flow.units[base[1]].sites[base[2]])
        found = set()
        for one in (self.flow.units[key] for key in keys):
            found.add(self.verdict(one))
            if ASKED in one.valid and GOES not in one.valid:
                found.add(ASKED)  # next() is called somewhere inside
        return STOPS if STOPS in found else ASKED if ASKED in found else None

    def verdict(self, unit, enough=STOPS):
        """STOPS, ASKED if its way with the errors was not understood, or None."""
        if enough in unit.valid:
            return STOPS
        helpers = [
            self.flow.units[end[1][1]].valid
            for site in unit.sites
            for item in site.func
            for _, end in self.ends(unit, item)
            if end[1][0] == "unit" and not end[2]
        ]
        if any(STOPS in valid for valid in helpers):
            return STOPS
        if ASKED in unit.valid and SEEN not in unit.valid:
            return ASKED
        return ASKED if any(ASKED in valid for valid in helpers) else None

    def ran(self, unit, checks):
        """await body("a").isInt().run(req)"""
        for site in unit.sites:
            for _, base, *_ in self.flow.object(site) if site.name == "run" else ():
                if base[0] == "call" and base[1] in self.flow.units:
                    maker = self.flow.units[base[1]]
                    yield from self.noted(checks(self.flow, maker, base))

    def chains(self, owner, site, checks):
        """The checks in validate([body("a").isInt()]), and in what a function gives."""
        values = [(owner, value) for value, _ in site.args]
        for one in site.func:
            for _, end in self.ends(owner, one):
                if end[1][0] == "unit" and not end[2]:
                    inner = self.flow.units[end[1][1]]
                    values.append((inner, inner.returns))
        for unit, value in values:
            for one in sorted(value, key=repr):
                for _, end in self.ends(unit, one) if len(one[0]) < 2 else ():
                    base = end[1]
                    if base[0] == "call" and base[1] in self.flow.units:
                        yield from checks(self.flow, self.flow.units[base[1]], base)

    def does(self, owner, item, checks):
        _, base, path, *_ = item
        if base[0] == "name":
            if CHECKING.search(".".join((str(base[1]), *path))):
                yield from self.doubted()
            return
        if base[0] == "unit" and not path:
            yield from self.function(base[1], checks)
        if base[0] != "call":
            return
        site = self.flow.units[base[1]].sites[base[2]]
        known = [*checks(self.flow, self.flow.units[base[1]], base)]
        if known:
            yield from self.noted(known)
            return
        inner = [*self.chains(owner, site, checks)]
        if any("oneOf" in str(key) for e in site.func for key in (e[1][1], *e[2])):
            inner = [
                (part, name, frozenset((DOUBT,)), True) for part, name, *_ in inner
            ]
        yield from self.noted(inner)
        made = [*self.made(owner, site)]
        schema = self.schema(owner, site)
        for key in made:
            yield from self.function(key, checks)
            for at, place in self.looks(self.flow.units[key]):
                yield from self.fitted(schema, at, self.part(owner, site, place))
        names = [site.name or ""]
        for _, start, inner, *_ in site.func:
            names += [str(start[1])] if start[0] == "name" else []
            names += inner
        if not made and any(map(CHECKING.search, names)):
            yield from self.doubted()
            for part in PARTS:
                yield from self.fitted(schema, (part,), (part,))

    # Schemas: validate(schema) and celebrate({ body: schema })

    def schema(self, owner, site):
        """{field: rules for which it is safe} of the schemas in a call"""
        found = {}
        for value, _ in site.args:
            for at, base, _, _, _, clean in self.flow.solve(owner, value):
                if base == ("schema",) and at:
                    found[at] = found.get(at, clean) & clean
        return found

    @staticmethod
    def fitted(schema, at, place):
        for field, labels in schema.items():
            name = field[len(at) :]
            if place and name and field[: len(at)] == at and EVERY not in name:
                full = ".".join(("~node.request", *place, *name))
                yield full, labels | {KNOWN}, False

    @staticmethod
    def part(owner, site, place):
        """req[part] in validate(schema, "query"): the part that the call names."""
        if place[0] != EVERY:
            return place
        texts = {e[1][1] for v, _ in site.args for e in v if e[1][0] == "const"}
        named = [part for part in PARTS if part in texts]
        return (named[0], *place[1:]) if len(named) == 1 else ()

    @staticmethod
    def noted(found):
        """Checks of express-validator, which only note an error."""
        for part, name, labels, waits in found:
            yield f"~node.request.{part}.{name}", labels, waits

    @staticmethod
    def doubted():
        for part in PARTS:
            yield f"~node.request.{part}", frozenset((DOUBT,)), False

    def function(self, key, checks):
        """What a middleware of the project writes into the request, and looks at."""
        unit = self.flow.units[key]
        yield from self.ran(unit, checks)
        request, wrote, rare = self.request(unit), {}, {}
        for target, path, value in unit.effects:
            for at, base, inner, *_ in target:
                place = (*inner, *path)
                if at or base != request or not place or place[0] not in PARTS:
                    continue
                for name, labels in self.written(unit, value, len(place)).items():
                    name = ".".join(("~node.request", *place, *name))
                    wrote[name] = wrote.get(name, labels) & labels
                    if (kept := unit.kept.get((request[2], *place))) is not None:
                        rare[name] = self.flow.labels(unit, kept, 0)
        for name, labels in sorted(wrote.items(), key=lambda e: e[0]):
            yield (
                name,
                (labels, rare[name]) if name in rare else labels | {WROTE},
                False,
            )
        for _, place in self.looks(unit):
            for part in PARTS if place[0] == EVERY else place[:1]:
                name = ".".join(("~node.request", part, *place[1:]))
                yield name, frozenset((DOUBT,)), False
        for (number, *place), labels in unit.passes.items():
            if number == request[2] and place[0] in PARTS:
                name = ".".join(("~node.request", *place))
                yield name, self.flow.labels(unit, labels, 0), False

    def written(self, unit, value, size):
        """{part of a value: rules for which it is safe}"""
        found = {}
        given = self.flow.solve(unit, value)
        if not given and not self.flow.turns[unit.id]:
            return {(): ALWAYS}  # known once that function was worked on
        for item in given:
            at, base, *_, clean = item
            if base[0] in ("input", "param"):
                labels = self.flow.labels(unit, clean, 0)
            else:  # a whole body from elsewhere may still be what the visitor sent
                labels = ALWAYS if size + len(at) > 1 else frozenset((DOUBT,))
            if EVERY not in at:
                found[at] = found.get(at, labels) & labels
        return found

    @staticmethod
    def request(unit):
        return "param", unit.id, int(len(unit.params) > 3 or unit.owner is not None)

    def looks(self, unit):
        """{(place in the argument, field)} of what goes into a function whose name says
        that it checks something."""
        request = self.request(unit)
        if unit.id not in self.touched:
            found = self.touched[unit.id] = set()
            inner = [u for u in self.flow.files[unit.id[0]].units if u.outer == unit.id]
            for one in (unit, *inner):
                for site in one.sites:
                    name = site.name or next(
                        (str(e[1][1]) for e in site.func if e[1][0] == "name"), ""
                    )
                    texts = {str(e[1][1]) for e in site.func if e[1][0] == "name"}
                    if QUIET.search(name) or not (
                        CHECKING.search(name)
                        or PARSES.fullmatch(name)
                        and not texts & {"JSON", "qs", "url", "path"}
                    ):
                        continue
                    for value, _ in site.args:
                        for at, base, path, *_ in value:
                            if base == request and path and path[0] in (*PARTS, EVERY):
                                found.add((at, path[:2]))
        return self.touched[unit.id]


__all__ = ["CHECKING", "KNOWN", "WROTE", "Routes"]
