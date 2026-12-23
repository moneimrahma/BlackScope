"""Which class a written name means, across the packages of one Java project."""

from collections import defaultdict

from .weakness_java_units import PACKAGES
from .weakness_names import Target

MAX_IMPLEMENTATIONS = 12
MAX_BASES = 12
LANG = frozenset(
    "Boolean Byte Character Class ClassLoader Double Exception Float Integer Long Math "
    "Object Process ProcessBuilder Runtime Short String StringBuilder StringBuffer System "
    "Thread Throwable Runnable Iterable Enum Number Void".split()
)
MOVED = (
    "jakarta.servlet.",
    "jakarta.ws.rs.",
    "jakarta.persistence.",
    "jakarta.annotation.",
    "jakarta.inject.",
    "jakarta.websocket.",
    "jakarta.mail.",
    "jakarta.xml.",
    "jakarta.validation.",
    "jakarta.enterprise.",
    "jakarta.faces.",
    "jakarta.jws.",
)


def texts(facts):
    """Keys that a file hands to put, also by the name of a constant."""
    found = set()
    for unit in facts.units:
        for site in unit.sites:
            if len(site.args) == 2 and any(e[2][-1:] == ("put",) for e in site.func):
                found |= {e[1][1] for e in site.args[0][0] if e[1][0] == "const"}
                names = {e[2][-1] for e in site.args[0][0] if e[2]}
                for target, path, value in unit.effects + facts.units[0].effects:
                    if path and path[-1] in names:
                        found |= {e[1][1] for e in value if e[1][0] == "const"}
    return {text for text in found if isinstance(text, str)}


class Space:
    """files: {path: Facts of weakness_java_units}. known: full names of library types
    that rules mention, which decide what an import with a star can mean."""

    def __init__(self, files, known=()):
        self.files, self.known = files, frozenset(known)
        self.index, self.lasts, self.found = {}, {}, {}
        self.commands = {}  # see weakness_java_mappers.holes
        self.cut = set()  # files with a class that has too many classes below it
        self.filled = set()  # keys that an aspect puts into what a method is given
        for facts in files.values():
            if any(
                name.endswith("Aspect")
                for s in facts.classes.values()
                for name, _ in s.marks
            ):
                self.filled |= texts(facts)
        for path, facts in files.items():
            front = facts.package + "." if facts.package else ""
            lasts = self.lasts[path] = {}
            for name in facts.classes:
                if ":" not in name:
                    self.index.setdefault(front + name, (path, name))
                    lasts.setdefault(name.rpartition(".")[2], name)
        for facts in files.values():
            for shape in facts.classes.values():
                for base, given in zip(shape.bases, shape.inner, strict=False):
                    if base.rpartition(".")[2] == "ServiceImpl" and given:
                        # MyBatis-Plus declares it there, with the first type.
                        own = given[0], [], frozenset()
                        shape.fields.setdefault("baseMapper", own)
        self.below = defaultdict(list)
        self.above = {}
        for path, facts in files.items():
            for name, shape in facts.classes.items():
                bases = []
                for base in shape.bases[:MAX_BASES]:
                    target = self.resolve(path, base)
                    if target is None:
                        bases.append((None, base))
                    elif target.path is None or target.name not in self.classes(target):
                        bases.append((None, target.name))
                    elif (target.path, target.name) != (path, name):
                        bases.append((target.path, target.name))
                        self.below[target.path, target.name].append((path, name))
                self.above[path, name] = bases

    def classes(self, target):
        return self.files[target.path].classes

    def resolve(self, path, name):
        """The Target of a class, or of something behind it, or None."""
        key = path, name
        if key not in self.found:
            self.found[key] = self._resolve(path, name)
        return self.found[key]

    def _resolve(self, path, name):
        facts = self.files.get(path)
        if facts is None or not name:
            return None
        first, dot, rest = name.partition(".")
        rest = dot + rest
        if name in facts.classes:
            return Target(path, name, facts.classes[name].line)
        if first in self.lasts[path]:
            return self._own(path, self.lasts[path][first] + rest)
        if first in facts.imports:
            return self.full(facts.imports[first] + rest)
        front = facts.package + "." if facts.package else ""
        if front + first in self.index:
            return self.full(front + name)
        for package, static in facts.stars:
            whole = f"{package}.{first}"
            if whole in self.index:
                return self.full(whole + rest)
            if not static and self.moved(whole) in self.known:
                return self.full(whole + rest)
        if first in LANG:
            return Target(None, "java.lang." + name)
        if first in PACKAGES and dot:
            return self.full(name)
        return None

    @staticmethod
    def moved(name):
        if name.startswith("jakarta.") and name.startswith(MOVED):
            return "javax." + name[8:]
        return name

    def _own(self, path, name):
        classes = self.files[path].classes
        known = name
        while known not in classes:
            known = known.rpartition(".")[0]
            if not known:
                return None
        return Target(path, name, classes[known].line)

    def full(self, name):
        known = name
        while known:
            if known in self.index:
                path, own = self.index[known]
                return Target(path, own + name[len(known) :], 1)
            known = known.rpartition(".")[0]
        return Target(None, self.moved(name))

    def kind_of(self, path, name):
        """class, interface, enum, record or @, and None outside the project."""
        target = self.resolve(path, name)
        shape = self.shape((target.path, target.name)) if target else None
        return shape and shape.kind

    # Classes

    def shape(self, kind):
        facts = self.files.get(kind[0])
        return facts.classes.get(kind[1]) if facts else None

    def bases(self, kind):
        """Every class above, the closest first. The path of one of a library is None."""
        found, waiting = {}, [kind]
        while waiting and len(found) < 40:
            for base in self.above.get(waiting.pop(0), ()):
                if base not in found:
                    found[base] = None
                    if base[0] is not None:
                        waiting.append(base)
        return [*found]

    def subs(self, kind):
        found, waiting = {}, [kind]
        while waiting and len(found) < 200:
            for sub in self.below.get(waiting.pop(0), ()):
                if sub not in found:
                    found[sub] = None
                    waiting.append(sub)
        return [*found]

    def field(self, kind, name):
        """The class that declares a field, and what it says about it."""
        for one in (kind, *self.bases(kind)):
            shape = self.shape(one) if one[0] is not None else None
            if shape is not None and name in shape.fields:
                return one, shape.fields[name]
        return None

    def declared(self, kind, name, count):
        """The units of this very class that take so many arguments."""
        shape = self.shape(kind)
        facts = self.files.get(kind[0])
        found = []
        for number in shape.methods.get(name, ()) if shape else ():
            unit = facts.units[number]
            size = len(unit.params) - (unit.owner is not None)
            if size == count or unit.many and count >= size - 1:
                found.append(unit)
        return found

    def methods(self, kind, name, count, above=False):
        """What a call can run: the closest definition, or if that has no body, those of
        the classes below. above: begin with the base classes, as super does."""
        found = []
        places = [] if above else [kind]
        for one in (*places, *self.bases(kind)):
            if one[0] is not None:
                found = self.declared(one, name, count)
                if found:
                    break
        closed = [unit for unit in found if not unit.open]
        if closed or above:
            return closed
        for sub in self.subs(kind):
            closed += [u for u in self.declared(sub, name, count) if not u.open]
            if len(closed) > MAX_IMPLEMENTATIONS:
                self.cut.add(kind[0])
                del closed[MAX_IMPLEMENTATIONS:]
                break
        return closed or found
