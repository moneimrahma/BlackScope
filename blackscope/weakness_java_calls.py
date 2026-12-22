"""What each call in a Java project reaches, by the types that are written.

This needs no values, so it is fast. The flow engine then only looks at methods that
lie between a place where input arrives and a dangerous call.
"""

from .weakness_java_units import plain, textual

MAX_KINDS = 6
MAX_DEEP = 40


def named(rules, name, path):
    """The full name of what a path reads, with the short names of kinds."""
    name = rules.kinds.get(name, name)
    for key in path:
        name = f"{name}.{key}"
        name = rules.kinds.get(name, name)
    return name


class Calls:
    def __init__(self, space, table):
        self.space, self.table = space, table
        self.units = {u.id: u for f in space.files.values() for u in f.units}
        self.typing, self.results, self.aims = {}, {}, {}
        self.deep = 0
        self.inner = {}
        for unit in self.units.values():
            for site in unit.sites:
                for value, _ in site.args:
                    for _, base, path, *_ in value:
                        self.held(unit.id, base, path)
            for value in (unit.returns, *(v for _, _, v in unit.effects)):
                for _, base, path, *_ in value:
                    self.held(unit.id, base, path)

    def held(self, unit, base, path):
        """A lambda or an object of a class without a name counts as called here."""
        if base[0] == "unit" and base[1] in self.units:
            self.inner.setdefault(unit, {})[base[1]] = None
        elif base[0] == "new" and ":" in base[2].rpartition(".")[2] and not path:
            shape = self.space.shape(base[1:])
            for numbers in shape.methods.values() if shape else ():
                for number in numbers:
                    self.inner.setdefault(unit, {})[base[1], number] = None

    # Types

    def of_type(self, path, kind):
        """("new", path, class) or ("name", library type) for a type that is written.
        None for numbers, texts and arrays."""
        key = path, kind
        if key not in self.typing:
            self.typing[key] = self._of_type(path, kind)
        return self.typing[key]

    def _of_type(self, path, kind):
        if not kind or kind.endswith("[]") or plain(kind) or textual(kind):
            return None
        target = self.space.resolve(path, kind)
        if target is None:
            return "name", kind + "()"
        if target.path is None:
            return "name", named(self.table, target.name + "()", ())
        if self.space.shape((target.path, target.name)):
            return "new", target.path, target.name
        return None

    def known(self, path, name, rest):
        """What a written name with a path is: (base, path). A name of a library is one
        whole name."""
        called, given = name.endswith("()"), rest
        whole = name.removesuffix("()")
        if not called:
            size = 0
            while size < len(rest) and rest[size].isidentifier():
                size += 1
            whole, rest = ".".join((name, *rest[:size])), rest[size:]
        target = self.space.resolve(path, whole)
        if target is None:
            return ("name", named(self.table, name, given)), ()
        if target.path is None:
            full = named(self.table, target.name + "()" * called, rest)
            return ("name", full), ()
        classes = self.space.files[target.path].classes
        own = target.name
        while own and own not in classes:
            own = own.rpartition(".")[0]
        inner = target.name[len(own) + 1 :]
        path2 = (*(inner.split(".") if inner else ()), *rest)
        return ("new" if called else "class", target.path, own), path2

    def kinds(self, unit, base, path):
        """The types that an entry of a value can have."""
        found = {}
        for one in self._start(unit, base):
            for last in self._behind(unit, one, path):
                found[last] = None
                if len(found) >= MAX_KINDS:
                    return found
        return found

    def _start(self, unit, base):
        kind = base[0]
        if kind == "param":
            owner = self.units[base[1]]
            if owner.owner and base[2] == 0:
                yield "new", *owner.owner
            for written in owner.types.get(base[2], ()):
                one = self.of_type(owner.id[0], written)
                if one:
                    yield one
        elif kind == "call":
            yield from self.result(base[1], base[2])
        elif kind == "var":
            owner = self.units[base[1]]
            if self.deep < MAX_DEEP:
                self.deep += 1
                for at, inner, path, *_ in owner.vars.get(base[2], ()):
                    if not at:
                        yield from self.kinds(owner, inner, path)
                self.deep -= 1
        elif kind in ("new", "class", "super", "name"):
            yield base

    def _behind(self, unit, one, path):
        """The type of a field of an object, and of a field of that."""
        if one[0] == "name":
            if path:
                base, rest = self.known(unit.id[0], one[1], path)
                if base[0] == "name":
                    yield base
                else:
                    yield from self._behind(unit, base, rest)
            else:
                base, rest = self.known(unit.id[0], one[1], ())
                yield base if not rest else one
            return
        for key in path:
            holder = self.space.field(one[1:], key) if one[0] != "name" else None
            if holder is None:
                return
            one = self.of_type(holder[0][0], holder[1][0])
            if one is None:
                return
        yield one

    # Calls

    def result(self, unit, number):
        key = unit, number
        if key in self.results:
            return self.results[key]
        self.results[key] = ()
        if self.deep > MAX_DEEP:
            self.space.cut.add(unit[0])
            return ()
        self.deep += 1
        found = {}
        for target in self.targets(self.units[unit], number):
            one = None
            if target[0] == "unit":
                callee = self.units[target[1]]
                one = self.of_type(callee.id[0], callee.result)
            elif target[0] == "class":
                one = "new", *target[1:]
            elif target[0] == "get":
                one = self.of_type(target[2][0], target[3])
            elif target[0] == "name" and not target[1].startswith("?"):
                name = target[1] + "()"
                one = "name", self.table.kinds.get(name, name)
            if one is not None:
                found[one] = None
        self.deep -= 1
        self.results[key] = tuple(found)[:MAX_KINDS]
        return self.results[key]

    def targets(self, unit, number):
        """("unit", id), ("class", path, name), ("get", ...) or ("name", full name)."""
        key = unit.id, number
        if key not in self.aims:
            self.aims[key] = ()
            self.aims[key] = tuple(self._targets(unit, unit.sites[number]))
        return self.aims[key]

    def _targets(self, unit, site):
        found, count = {}, len(site.args)
        for at, base, path, *_ in site.func:
            if at:
                continue
            if base[0] == "unit":
                found[base] = None
                continue
            if not path:
                for one in self._start(unit, base):
                    if one[0] == "name":
                        one, rest = self.known(unit.id[0], one[1], ())
                        if rest:
                            for kind in self._behind(unit, one, rest[:-1]):
                                found.update(self.reached(kind, rest[-1], count))
                            continue
                    found[one] = None
                continue
            for kind in self.kinds(unit, base, path[:-1]):
                found.update(self.reached(kind, path[-1], count))
            if not found and base[0] not in ("new", "class", "super"):
                found["name", "?." + path[-1]] = None
        return found

    def reached(self, kind, name, count):
        """What a method of a type is."""
        if kind[0] == "name":
            base, rest = self.known("", kind[1], (name,))
            return {base: None} if not rest else {}
        own = kind[1:]
        if name == "<init>":
            above = self.space.bases(own)[:1] if kind[0] == "super" else [own]
            return {
                ("unit", u.id): None
                for one in above
                if one[0] is not None
                for u in self.space.declared(one, name, count)
            }
        units = self.space.methods(own, name, count, kind[0] == "super")
        if units:
            return {("unit", u.id): None for u in units}
        some = self.accessor(own, name, count)
        if some is not None:
            return {some: None}
        library = [b for b in self.space.bases(own) if b[0] is None]
        found = {
            ("name", named(self.table, other + "()", (name,))): None
            for _, other in library
        }
        return found or {("name", "?." + name): None}

    def accessor(self, kind, name, count):
        """getName and setName that a program writes, such as Lombok."""
        for front, wanted in (("get", 0), ("is", 0), ("set", 1), ("", count)):
            if not name.startswith(front) or count != wanted or count > 1:
                continue
            short = name[len(front) :]
            for one in (short[:1].lower() + short[1:], short, name):
                holder = self.space.field(kind, one) if one else None
                if holder is not None:
                    return ("set" if count else "get"), one, holder[0], holder[1][0]
        return None

    def below(self, unit):
        """Every unit that this one calls or holds."""
        found = dict.fromkeys(self.inner.get(unit.id, ()))
        for number, site in enumerate(unit.sites):
            if site.kind == "return":
                continue
            for target in self.targets(unit, number):
                if target[0] == "unit":
                    found[target[1]] = None
                elif target[0] == "class":
                    count = len(site.args)
                    for maker in self.space.declared(target[1:], "<init>", count):
                        found[maker.id] = None
        return found

    def names(self, unit):
        """The library calls of a unit: (number of the site, name)."""
        for number in range(len(unit.sites)):
            for target in self.targets(unit, number):
                if target[0] == "name":
                    yield number, target[1]


def between(calls, table, handlers):
    """Units that lie between a place where input arrives and a dangerous call."""
    edges = {key: calls.below(unit) for key, unit in calls.units.items()}
    up = {}
    for key, callees in edges.items():
        for callee in callees:
            up.setdefault(callee, []).append(key)
    sinks = {name for name, some in table.sinks.items() if some}
    lasts = {name.rpartition(".")[2] for name in sinks}
    asks = {name.rpartition(".")[2].removesuffix("()") for name in table.sources}
    given, ends = set(), {*calls.space.commands}
    for one in handlers:
        if one.inputs:
            given.add(one.unit.id)
        if one.page or one.view:
            ends.add(one.unit.id)
    for key, unit in calls.units.items():
        for _, name in calls.names(unit):
            last = name.rpartition(".")[2]
            if name in sinks or name.startswith("?") and last in lasts:
                ends.add(key)
            if last in asks and (name.startswith("?") or name + "()" in table.sources):
                given.add(key)
        for target, path, _ in unit.effects:
            # What one method keeps in the object, the others can read.
            if key in given and path and any(e[1][0] == "param" for e in target):
                given.update(siblings(calls, unit))
                break
    top = reach(given, up) & reach(ends, up)
    return reach(top, edges)


def siblings(calls, unit):
    shape = calls.space.shape(unit.owner) if unit.owner else None
    for numbers in shape.methods.values() if shape else ():
        for number in numbers:
            yield unit.id[0], number


def reach(start, edges):
    found, waiting = set(start), [*start]
    while waiting:
        for other in edges.get(waiting.pop(), ()):
            if other not in found:
                found.add(other)
                waiting.append(other)
    return found
