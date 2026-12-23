"""Find out what each name, field and call of a Go project stands for.

Go writes most types down, so this follows declarations instead of guessing: package
names over all files of a folder, imports between the folders of the project, struct
fields, methods, embedded types and what functions return. The result is written into
aim and type of the nodes of go_syntax. Libraries are known from go_library only.

A type is a tuple: ("named", full name, types in brackets), ("pointer", type),
("list", type), ("map", key, type), ("chan", type), ("tuple", types...),
("func", parameters, results, whether the last one repeats), ("struct", owner, node),
("interface", owner, node), ("basic", name), ("package", path), ("type", type),
("library", path) for a value of a library about which nothing more is known, or None.

An aim is a tuple of targets: a Func of the project, or the full name of something in a
library as text. A local name has its number in the function, a name of the package a
Global, and a field ("field", full name of the owner's type, name).
"""

import posixpath
import re
from dataclasses import dataclass, field

from . import go_syntax as go
from .crypto_go_reader import module
from .go_library import BASIC, CALLBACKS, CHAINED, ITEMS, SAME, TYPES, member

MAX_HOPS = 12
MAX_TARGETS = 24
MAX_LEVELS = 12  # types embedded in each other
BUILTIN = frozenset(
    "append cap clear close complex copy delete imag len make max min new panic print "
    "println real recover".split()
)
CONSTANT = {"true": "bool", "false": "bool", "iota": "int", "nil": None}
STRING, INTEGER = ("basic", "string"), ("basic", "int")
BOOLEAN, ERROR = ("basic", "bool"), ("basic", "error")
# Files for one system that have a twin for another one.
SYSTEMS = re.compile(
    r"_(?:windows|darwin|freebsd|netbsd|openbsd|plan9|js|wasm|solaris|aix|android|ios|"
    r"dragonfly|illumos|arm|arm64|386)\.go"
)
TEST_FILES = re.compile(
    r"(?i)(?:^|/)(?:tests?|testdata|testutils?|e2e[\w-]*|mocks?|testing)/|_testing\.go$"
)
TESTS = frozenset(("testing", "net/http/httptest"))
# An old name for the same function.
ALIKE = {"path/filepath.HasPrefix": "strings.HasPrefix"}
MODULE = re.compile(r"(?m)^[ \t]*module[ \t]+\"?([^\s\"]{1,300})")
GOES = re.compile(r"(?m)^[ \t]*go[ \t]+1\.([0-9]{1,3})")
REPLACE = re.compile(
    r"(?m)^[ \t]*(?:replace[ \t]+)?(\S{1,300})(?:[ \t]+v\S+)?[ \t]+=>[ \t]+(\.{1,2}/\S{0,300})"
)


@dataclass(slots=True, eq=False)
class Func:
    """A function of the project. name is Type.Name for a method."""

    package: str
    path: str
    name: str
    node: go.Function
    owner: str | None = None
    generic: tuple = ()
    signature: tuple | None = None
    receiver: tuple | None = None
    # Numbers of local names, in the order in which they are declared.
    locals: int = 0


@dataclass(slots=True, eq=False)
class Defined:
    """A type of the project."""

    full: str
    source: object
    node: go.Type
    methods: dict = field(default_factory=dict)
    shape: tuple | None = None
    known: bool = False


@dataclass(slots=True, eq=False)
class Global:
    """A variable or constant of a package. index: which of the names it is."""

    full: str
    source: object
    node: go.Declare
    index: int
    type: tuple | None = None
    known: bool = False


@dataclass(slots=True, eq=False)
class Source:
    """One file with the names that its imports give."""

    path: str
    package: str
    file: go.File
    imports: dict = field(default_factory=dict)


@dataclass(slots=True, eq=False)
class Package:
    path: str
    name: str = ""
    sources: list = field(default_factory=list)
    names: dict = field(default_factory=dict)


def settings(text):
    """The path of the module, the folders that replace other modules, and the second
    number of its Go version, which is 0 if none is given."""
    found, goes = MODULE.search(text), GOES.search(text)
    replaced = dict(REPLACE.findall(text)[:200])
    return (found[1] if found else None), replaced, int(goes[1]) if goes else 0


def above(path):
    """The folders of a file, from the nearest to the root of the project."""
    while path:
        path = path.rpartition("/")[0]
        yield path


def short(path):
    """The likely name of a library package, from its path."""
    last = module(path).rpartition("/")[2]
    last = re.sub(r"\.(?:v[0-9]+|go)\Z", "", last)
    return re.sub(r"\A(?:go|golang)[-.]|[-.](?:go|golang)\Z", "", last)


class World:
    """All packages of one project.

    files: {path: go_syntax.File}. modules: {folder: what settings gives}.
    """

    def __init__(self, files, modules):
        self.modules = {
            folder: name or f"local:{folder}" for folder, (name, *_) in modules.items()
        }
        self.goes = {folder: goes for folder, (*_, goes) in modules.items()}
        self.replaced = {
            name: posixpath.normpath(posixpath.join(folder, target))
            for folder, (_, changes, _) in modules.items()
            for name, target in changes.items()
        }
        self.packages, self.types, self.folders = {}, {}, {}
        self.functions, self.busy = [], set()
        self.wide = False  # filled by go_link when it is needed
        self.cut = set()  # files of which something was left out
        for path, file in files.items():
            if path.endswith("_test.go"):
                continue
            place = self.place(posixpath.dirname(path))
            source = Source(path, place, file)
            self.packages.setdefault(place, Package(place)).sources.append(source)
        for package in self.packages.values():
            package.sources.sort(key=lambda s: (bool(SYSTEMS.search(s.path)), s.path))
            self._declare(package)
        for package in self.packages.values():
            for source in package.sources:
                self._imports(source)
        for function in self.functions:
            self._sign(function)
        self.tests = self.helpers()

    # Packages

    def helpers(self):
        """Files that only help tests, whatever their names are."""
        files = [s for package in self.packages.values() for s in package.sources]
        found = {
            s.path for s in files if TESTS.intersection(p for _, p in s.file.imports)
        }
        used = {s.package for s in files if s.path not in found}
        used |= {
            self.found(path)
            for s in files
            if s.path not in found
            for _, path in s.file.imports
        }
        served = {  # what the app itself imports, also from a folder with such a name
            self.found(path)
            for s in files
            if s.path not in found and not TEST_FILES.search(s.path)
            for _, path in s.file.imports
        }
        taken = {}
        for function in self.functions:
            kinds = [strip(kind) for kind in function.signature[1]]
            asks = any(k and str(k[1]).startswith("testing.") for k in kinds)
            taken[function.path] = taken.get(function.path, True) and asks
        return {
            s.path
            for s in files
            if s.file.aside
            or TEST_FILES.search(s.path)
            and s.package not in served
            or s.path in found
            and (
                taken.get(s.path)
                or s.package not in used
                and self.packages[s.package].name != "main"
            )
        }

    def place(self, folder):
        """The import path of a folder."""
        parent = folder
        while True:
            if parent in self.modules:
                rest = folder[len(parent) :].strip("/")
                base = self.modules[parent]
                return f"{base}/{rest}" if rest else base
            if not parent:
                return f"local:{folder}"
            parent = posixpath.dirname(parent)

    def _declare(self, package):
        waiting = []
        for source in package.sources:
            package.name = package.name or source.file.package
            for node in source.file.types:
                full = f"{package.path}.{node.name}"
                if node.name not in package.names:
                    entry = Defined(full, source, node)
                    package.names[node.name] = self.types[full] = entry
            for node in source.file.values:
                for index, name in enumerate(node.names):
                    full = f"{package.path}.{name}"
                    entry = Global(full, source, node, index)
                    package.names.setdefault(name, entry)
            for node in source.file.functions:
                waiting.append((source, node))
        for source, node in waiting:
            if node.receiver is None:
                function = Func(package.path, source.path, node.name, node)
                function.generic = tuple(node.generic)
                self.functions.append(function)
                if node.name not in ("init", "main", "_"):
                    package.names.setdefault(node.name, function)
                continue
            owner, generic = self._owner(node.receiver[1])
            name = f"{owner}.{node.name}"
            function = Func(package.path, source.path, name, node, owner, generic)
            self.functions.append(function)
            entry = package.names.get(owner)
            if isinstance(entry, Defined):
                entry.methods.setdefault(node.name, function)

    @staticmethod
    def _owner(shape):
        if isinstance(shape, go.Unary):
            shape = shape.value
        generic = ()
        if isinstance(shape, go.Index):
            generic = tuple(k.name for k in shape.keys if isinstance(k, go.Ident))
            shape = shape.base
        return (shape.name if isinstance(shape, go.Ident) else ""), generic

    def _imports(self, source):
        guessed = {}
        for name, path in source.file.imports:
            target = self.found(path)
            if name == ".":
                source.imports.setdefault(".", []).append(target or module(path))
            elif name and name != "_":
                source.imports[name] = target or module(path)
            elif target:
                source.imports[self.packages[target].name] = target
            elif name is None:
                source.imports[short(path)] = module(path)
                for part in re.split(r"[-._/]", module(path))[-4:]:
                    guessed.setdefault(part, module(path))
        for part, path in guessed.items():
            source.imports.setdefault("?" + part, path)

    def found(self, path):
        """The package of the project with this import path."""
        if path in self.packages:
            return path
        for name, folder in self.replaced.items():
            if path == name or path.startswith(name + "/"):
                place = self.place((folder + path[len(name) :]).lstrip("./"))
                if place in self.packages:
                    return place
        return None

    def _sign(self, function):
        source = self.source(function)
        node = function.node
        hidden = frozenset(function.generic)
        function.signature = self.shape(node.shape, source, hidden)
        if function.owner is not None and node.receiver:
            args = tuple(("basic", "any") for _ in function.generic)
            kind = ("named", f"{function.package}.{function.owner}", args)
            pointer = isinstance(node.receiver[1], go.Unary)
            function.receiver = ("pointer", kind) if pointer else kind

    def source(self, function):
        package = self.packages[function.package]
        return next(s for s in package.sources if s.path == function.path)

    # Types that are written in the code

    def shape(self, node, source, hidden=frozenset()):
        """The type that a node of go_syntax writes. hidden: names of type parameters."""
        if node is None:
            return None
        if isinstance(node, go.Ident):
            name = node.name
            if name in hidden:
                return ("parameter", name)
            entry = self.named(name, source)
            if isinstance(entry, Defined):
                return ("named", entry.full, ())
            if isinstance(entry, str):
                return ("named", entry, ())
            return ("basic", name) if name in BASIC else None
        if isinstance(node, go.Select) and isinstance(node.base, go.Ident):
            package = self.imported(node.base.name, source)
            return ("named", f"{package}.{node.name}", ()) if package else None
        if isinstance(node, go.Unary) and node.operator == "*":
            return ("pointer", self.shape(node.value, source, hidden))
        if isinstance(node, go.ListOf):
            return ("list", self.shape(node.item, source, hidden))
        if isinstance(node, go.MapOf):
            key = self.shape(node.key, source, hidden)
            return ("map", key, self.shape(node.item, source, hidden))
        if isinstance(node, go.ChanOf):
            return ("chan", self.shape(node.item, source, hidden))
        if isinstance(node, go.FuncOf):
            given = tuple(self.shape(s, source, hidden) for _, s in node.parameters)
            results = tuple(self.shape(s, source, hidden) for _, s in node.results)
            return ("func", given, results, node.variadic)
        if isinstance(node, go.StructOf):
            return ("struct", source, node)
        if isinstance(node, go.InterfaceOf):
            return ("interface", source, node)
        if isinstance(node, go.Index):
            base = self.shape(node.base, source, hidden)
            if base and base[0] == "named":
                args = tuple(self.shape(k, source, hidden) for k in node.keys)
                return ("named", base[1], args)
        return None

    def named(self, name, source):
        """What a name means in a file: an entry, or the full name in a library."""
        entry = self.packages[source.package].names.get(name)
        if entry is None:
            for path in source.imports.get(".", ()):
                if path in self.packages:
                    entry = entry or self.packages[path].names.get(name)
                elif name[:1].isupper():
                    entry = entry or f"{path}.{name}"
        return entry

    @staticmethod
    def imported(name, source):
        return source.imports.get(name) or source.imports.get("?" + name)

    def under(self, kind):
        """What a type of the project is made of, with its own types filled in."""
        for _ in range(MAX_HOPS):
            if not kind or kind[0] != "named" or kind[1] not in self.types:
                return kind
            entry = self.types[kind[1]]
            if not entry.known:
                entry.known = True
                hidden = frozenset(entry.node.generic)
                entry.shape = self.shape(entry.node.shape, entry.source, hidden)
            args = kind[2]
            kind = entry.shape
            if args and len(args) == len(entry.node.generic):
                kind = filled(kind, dict(zip(entry.node.generic, args, strict=True)))
        return kind

    def alias(self, kind):
        """The type behind type A = B, or behind type A B for a library type B."""
        for _ in range(MAX_HOPS):
            if not kind or kind[0] != "named" or kind[1] not in self.types:
                break
            entry = self.types[kind[1]]
            if not entry.node.alias:
                break
            kind = (
                self.under(("named", kind[1], ())) if entry.known else self.under(kind)
            )
        return kind

    # Members

    def lookup(self, kind, name):
        """What value.name is: ("method", Funcs, type), ("field", owner, type, None),
        ("library", full name, type), or None."""
        level, seen = [strip(kind)], set()
        outside = None
        for _ in range(MAX_LEVELS):
            following = []
            for kind in level:
                kind = strip(self.alias(kind))
                if not kind or kind in seen:
                    continue
                if kind[0] in ("named", "library"):
                    seen.add(kind)
                if kind[0] == "library":
                    outside = outside or ("library", f"{kind[1]}.?.{name}", kind)
                    continue
                if kind[0] == "named" and kind[1] not in self.types:
                    known = member(kind[1], name)
                    if known:
                        return ("library", *known)
                    outside = outside or self._unlisted(kind[1], name)
                    continue
                if kind[0] == "named":
                    entry = self.types[kind[1]]
                    if name in entry.methods:
                        function = entry.methods[name]
                        shape = function.signature
                        if function.generic and len(function.generic) == len(kind[2]):
                            known = dict(zip(function.generic, kind[2], strict=True))
                            shape = filled(shape, known)
                        return ("method", (function,), shape)
                under = self.under(kind)
                if not under:
                    continue
                if under[0] == "interface":
                    found = self._interface(kind, under, name)
                    if found:
                        return found
                    following += self._parents(under)
                elif under[0] == "struct":
                    owner = kind[1] if kind[0] == "named" else ""
                    found, inner = self._field(under, owner, name, kind)
                    if found:
                        return found
                    following += inner
                elif under[0] == "named" and under[1] not in self.types:
                    known = member(under[1], name)
                    if known:
                        return ("library", *known)
            if not following:
                break
            level = following
        else:
            self.short(kind)
        return outside

    def short(self, kind):
        kind = strip(kind)
        entry = self.types.get(kind[1]) if kind and kind[0] == "named" else None
        if entry:
            self.cut.add(entry.source.path)

    @staticmethod
    def _unlisted(kind, name):
        base = SAME.get(kind, kind)
        same = ("pointer", ("named", kind, ())) if base in CHAINED else None
        path = kind.rpartition(".")[0]
        return ("library", f"{base}.{name}", same or ("library", path))

    def _field(self, under, owner, name, kind):
        _, source, node = under
        inner = []
        hidden, known = frozenset(), {}
        if kind[0] == "named" and kind[2]:
            generic = self.types[kind[1]].node.generic
            if len(generic) == len(kind[2]):
                hidden = frozenset(generic)
                known = dict(zip(generic, kind[2], strict=True))
        for label, shape, _ in node.fields:
            if label is None:
                called = shape.value if isinstance(shape, go.Unary) else shape
                called = called.base if isinstance(called, go.Index) else called
                label = getattr(called, "name", None)
                if label != name:
                    inner.append(filled(self.shape(shape, source, hidden), known))
            if label == name:
                found = filled(self.shape(shape, source, hidden), known)
                return ("field", owner, found), ()
        return None, [strip(kind) for kind in inner if kind]

    def _parents(self, under):
        return [strip(self.shape(e, under[1])) for e in under[2].embedded]

    def _interface(self, kind, under, name):
        shape = under[2].methods.get(name)
        if shape is None:
            return None
        found = []
        for entry in self.implementing(kind, under):
            function = self._promoted(entry, name)
            if function and function not in found:
                found.append(function)
        if len(found) > MAX_TARGETS:
            self.cut.add(under[1].path)
        return ("method", tuple(found[:MAX_TARGETS]), self.shape(shape, under[1]))

    def _promoted(self, entry, name):
        """The method of a type, also one of a type that is embedded in it."""
        if name in entry.methods:
            return entry.methods[name]
        level, seen = [("named", entry.full, ())], set()
        for _ in range(MAX_LEVELS):
            following = []
            for kind in level:
                if kind in seen:
                    continue
                seen.add(kind)
                under = self.under(kind)
                if not under or under[0] != "struct":
                    continue
                for inner in self._field(under, "", "", kind)[1]:
                    known = self.types.get(inner[1]) if inner[0] == "named" else None
                    if known and name in known.methods:
                        return known.methods[name]
                    if known:
                        following.append(inner)
            level = following
        return None

    def names(self, under, depth=0):
        """The names of all methods of an interface."""
        found = set(under[2].methods)
        for parent in self._parents(under) if depth < 5 else ():
            below = self.under(parent)
            if below and below[0] == "interface":
                found |= self.names(below, depth + 1)
        return found

    def implementing(self, kind, under):
        """Types of the project that have all methods of an interface. What can only write
        is mostly a file, a hash or a buffer of a library, so it stands for none of them."""
        cache = self.folders
        key = kind[1] if kind[0] == "named" else id(under[2])
        if key not in cache:
            wanted, found = self.names(under), []
            if wanted and wanted != {"Write"}:
                for full, methods in self.having().items():
                    if wanted <= methods:
                        found.append(self.types[full])
            cache[key] = found
        return cache[key]

    def having(self):
        """{full name of a type: the names of all its methods}"""
        if "" not in self.folders:
            table = {}

            def gather(full, depth):
                if full in table:
                    return table[full]
                entry = self.types.get(full)
                if entry is None or depth > MAX_LEVELS:
                    return set()
                table[full] = found = set(entry.methods)
                under = self.under(("named", full, ()))
                if under and under[0] == "struct":
                    kind = ("named", full, ())
                    for inner in self._field(under, "", "", kind)[1]:
                        if inner and inner[0] == "named":
                            found |= gather(inner[1], depth + 1)
                elif under and under[0] == "interface":
                    found |= self.names(under)
                return found

            for full in self.types:
                gather(full, 0)
            self.folders[""] = {
                full: names
                for full, names in table.items()
                if names and (self.under(("named", full, ())) or " ")[0] != "interface"
            }
        return self.folders[""]

    def value(self, entry):
        """The type of a variable of a package."""
        if not entry.known:
            entry.known = True
            node, source = entry.node, entry.source
            if node.shape is not None:
                entry.type = self.shape(node.shape, source)
            elif len(node.values) == len(node.names):
                names = Names(self, source)
                entry.type = names.expression(node.values[entry.index])
            elif node.values:
                whole = Names(self, source).expression(node.values[0])
                entry.type = part(whole, entry.index)
        return entry.type


def strip(kind):
    while kind and kind[0] == "pointer":
        kind = kind[1]
    return kind


def part(kind, index):
    if kind and kind[0] == "tuple":
        return kind[index + 1] if index + 1 < len(kind) else None
    if kind and kind[0] == "library":
        return kind
    return kind if index == 0 else None


def filled(kind, known):
    """A type with the parameters of a generic one replaced."""
    if not known or not kind:
        return kind
    if kind[0] == "parameter":
        return known.get(kind[1])
    if kind[0] in ("struct", "interface", "basic", "package", "library"):
        return kind
    return tuple(
        filled(item, known)
        if isinstance(item, tuple) and item and isinstance(item[0], str)
        else tuple(filled(i, known) for i in item)
        if isinstance(item, tuple)
        else item
        for item in kind
    )


class Names:
    """Go through one function and write aims and types into its nodes."""

    def __init__(self, world, source, hidden=frozenset()):
        self.world, self.source, self.hidden = world, source, hidden
        self.scopes, self.count, self.shapes = [{}], 0, {}
        self.results = []

    def shape(self, node):
        if isinstance(node, go.Ident) and (local := self.local_type(node.name)):
            return local
        return self.world.shape(node, self.source, self.hidden)

    def local_type(self, name):
        for scope in reversed(self.scopes):
            if name in scope:
                kind = scope[name][1]
                return kind[1] if kind and kind[0] == "type" else None
        return None

    def declare(self, name, kind):
        if name == "_" or name is None:
            return None
        self.count += 1
        self.scopes[-1][name] = self.count, kind
        return self.count

    def function(self, function):
        node = function.node
        self.hidden = frozenset(function.generic)
        if node.receiver and node.receiver[0]:
            self.declare(node.receiver[0], function.receiver)
        self.body(node.shape, function.signature, node.body or ())
        function.locals = self.count

    def body(self, shape, signature, body):
        kinds = signature[1] if signature else ()
        for (name, _), kind in zip(shape.parameters, kinds, strict=False):
            self.declare(name, kind)
        results = signature[2] if signature else ()
        for (name, _), kind in zip(shape.results, results, strict=False):
            self.declare(name, kind)
        self.results.append(results)
        self.block(body)
        self.results.pop()

    # Statements

    def block(self, body):
        self.scopes.append({})
        for node in body:
            self.statement(node)
        self.scopes.pop()

    def statement(self, node):
        method = getattr(self, "_" + type(node).__name__, None)
        if method:
            method(node)
        else:
            self.expression(node)

    def _Body(self, node):
        self.block(node.body)

    def _Assign(self, node):
        kinds = self.values(node.values, len(node.targets), node)
        for target, kind in zip(node.targets, kinds, strict=True):
            fresh = node.operator == ":=" and isinstance(target, go.Ident)
            if fresh and target.name != "_" and target.name not in self.scopes[-1]:
                target.aim, target.type = self.declare(target.name, kind), kind
            elif not (isinstance(target, go.Ident) and target.name == "_"):
                self.expression(target)

    def values(self, nodes, count, holder=None):
        if len(nodes) == count:
            return [self.expression(node) for node in nodes]
        if len(nodes) == 1:
            whole = self.expression(nodes[0])
            return [part(whole, index) for index in range(count)]
        for node in nodes:
            self.expression(node)
        return [None] * count

    def _Declare(self, node):
        shape = self.shape(node.shape) if node.shape is not None else None
        kinds = self.values(node.values, len(node.names))
        node.aim = [
            self.declare(name, shape or kind)
            for name, kind in zip(node.names, kinds, strict=True)
        ]
        node.type = [shape or kind for kind in kinds]

    def _Type(self, node):
        shape = self.shape(node.shape)
        self.scopes[-1][node.name] = 0, ("type", shape)

    def _If(self, node):
        self.scopes.append({})
        for entry in (*node.first, node.test):
            if entry is not None:
                self.statement(entry)
        self.block(node.body)
        self.block(node.orelse)
        self.scopes.pop()

    def _For(self, node):
        self.scopes.append({})
        for entry in (*node.first, node.test, *node.last):
            if entry is not None:
                self.statement(entry)
        self.block(node.body)
        self.scopes.pop()

    def _Range(self, node):
        base = self.world.under(self.library_entry(strip(self.expression(node.base))))
        key, item = INTEGER, None
        if base and base[0] == "list":
            item = base[1]
        elif base and base[0] == "map":
            key, item = base[1], base[2]
        elif base and base[0] == "chan":
            key = base[1]
        elif base == STRING:
            item = ("basic", "rune")
        elif base and base[0] == "func" and base[1] and base[1][0]:
            each = base[1][0]
            given = each[1] if each[0] == "func" else ()
            key, item = (*given, None, None)[:2]
        self.scopes.append({})
        for target, kind in zip(node.targets, (key, item), strict=False):
            if node.declares and isinstance(target, go.Ident):
                target.aim, target.type = self.declare(target.name, kind), kind
            else:
                self.expression(target)
        self.block(node.body)
        self.scopes.pop()

    @staticmethod
    def library_entry(kind):
        if kind and kind[0] == "named" and kind[1] in ITEMS:
            item = ITEMS[kind[1]]
            listed = item[0] == "named"
            return ("list", item) if listed else ("map", STRING, item)
        return kind

    def _Switch(self, node):
        self.scopes.append({})
        for entry in (*node.first, node.subject):
            if entry is not None:
                self.statement(entry)
        for values, body in node.cases:
            for value in values or ():
                self.expression(value)
            self.block(body)
        self.scopes.pop()

    def _TypeSwitch(self, node):
        self.scopes.append({})
        for entry in node.first:
            self.statement(entry)
        subject = self.expression(node.subject)
        node.aim, node.kinds = [], []
        for shapes, body in node.cases:
            self.scopes.append({})
            node.kinds.append([self.shape(shape) for shape in shapes or ()])
            kind = node.kinds[-1][0] if shapes and len(shapes) == 1 else subject
            node.aim.append(self.declare(node.name, kind))
            self.block(body)
            self.scopes.pop()
        self.scopes.pop()

    def _Choose(self, node):
        for entry, body in node.cases:
            self.scopes.append({})
            if entry is not None:
                self.statement(entry)
            self.block(body)
            self.scopes.pop()

    def _Return(self, node):
        for value in node.values:
            self.expression(value)

    def _Later(self, node):
        self.expression(node.call)

    def _Jump(self, node):
        pass

    def _Send(self, node):
        self.expression(node.channel)
        self.expression(node.value)

    # Expressions

    def expression(self, node, wanted=None):
        if node is None:
            return None
        node.type = kind = getattr(self, "x_" + type(node).__name__)(node, wanted)
        return kind

    def x_Text(self, node, _):
        return STRING

    def x_Number(self, node, _):
        return INTEGER

    def x_Ident(self, node, _):
        name = node.name
        for scope in reversed(self.scopes):
            if name in scope:
                node.aim, kind = scope[name]
                return kind
        entry = self.world.named(name, self.source)
        if isinstance(entry, Defined):
            return ("type", ("named", entry.full, ()))
        if isinstance(entry, Global):
            node.aim = entry
            return self.world.value(entry)
        if isinstance(entry, Func):
            node.aim = (entry,)
            return entry.signature
        if isinstance(entry, str):
            return self.outside(node, entry)
        path = self.world.imported(name, self.source)
        if path:
            return ("package", path)
        if name in CONSTANT:
            return ("basic", CONSTANT[name]) if CONSTANT[name] else None
        if name in BASIC:
            return ("type", ("basic", name))
        if name in BUILTIN:
            node.aim = (f"builtin.{name}",)
        return None

    def outside(self, node, full):
        """Something in a library."""
        full = ALIKE.get(full, full)
        node.aim = (full,)
        return TYPES.get(full)

    def x_Select(self, node, _):
        base = self.expression(node.base)
        if base and base[0] == "package":
            path = base[1]
            if path not in self.world.packages:
                return self.outside(node, f"{path}.{node.name}")
            entry = self.world.packages[path].names.get(node.name)
            if isinstance(entry, Defined):
                return ("type", ("named", entry.full, ()))
            if isinstance(entry, Global):
                node.aim = entry
                return self.world.value(entry)
            if isinstance(entry, Func):
                node.aim = (entry,)
                return entry.signature
            return None
        if base and base[0] == "type":
            base = base[1]
        found = self.world.lookup(base, node.name) if base else None
        if found is None:
            if base is None or base[0] in ("basic", "parameter"):
                node.aim = (f"?.{node.name}",)
            return ERROR_METHOD if node.name == "Error" else None
        what, target, kind = found
        if what == "library":
            node.aim = (target,)
        elif what == "method":
            node.aim = target or (f"?.{node.name}",)
        else:
            node.aim = ("field", target, node.name)
        return kind

    def x_Call(self, node, _):
        func = node.func
        kind = self.expression(func)
        aim = func.aim if isinstance(func, (go.Ident, go.Select, go.Index)) else None
        if kind and kind[0] == "type":
            for arg in node.args:
                self.expression(arg)
            node.aim = "convert"
            return kind[1]
        if aim == ("builtin.make",) or aim == ("builtin.new",):
            for arg in node.args[1:]:
                self.expression(arg)
            shape = self.shape(node.args[0]) if node.args else None
            node.aim = aim
            return ("pointer", shape) if aim[0] == "builtin.new" else shape
        wanted = kind[1] if kind and kind[0] == "func" else ()
        known = aim if isinstance(aim, tuple) and aim[:1] != ("field",) else ()
        if len(known) == 1 and known[0] in CALLBACKS:
            given = tuple(("named", name, ()) for name in CALLBACKS[known[0]])
            wanted = (("func", given, (), False),) * len(node.args)
        for index, arg in enumerate(node.args):
            self.expression(arg, wanted[index] if index < len(wanted) else None)
        node.aim = known or None
        return self.called(node, kind, known)

    def called(self, node, kind, aim):
        if kind and kind[0] == "func":
            results = kind[2]
            if aim and isinstance(aim[0], Func) and aim[0].node.generic:
                results = self.inferred(aim[0], node, results)
            if not results:
                return None
            return results[0] if len(results) == 1 else ("tuple", *results)
        if not aim:
            under = self.world.under(kind)
            if under and under is not kind and under[0] == "func":
                return self.called(node, under, aim)
            return None
        if aim[0] == "builtin.append":
            return node.args[0].type if node.args else None
        if isinstance(aim[0], str) and aim[0].startswith("builtin."):
            return INTEGER
        if isinstance(aim[0], str) and kind is None and aim[0][:2] != "?.":
            return ("library", aim[0].rpartition(".")[0].partition(".?")[0])
        return kind

    @staticmethod
    def inferred(function, node, results):
        """Fill the types of a generic function in from its arguments."""
        names, known = function.node.generic, {}
        function.generic = tuple(names)
        if isinstance(node.func, go.Index):
            shapes = [k.type for k in node.func.keys]
            for name, kind in zip(names, shapes, strict=False):
                known[name] = kind[1] if kind and kind[0] == "type" else kind
        wanted = function.signature[1]
        for shape, arg in zip(wanted, node.args, strict=False):
            match(shape, arg.type, known)
        return tuple(filled(kind, known) for kind in results)

    def x_Index(self, node, _):
        base = self.expression(node.base)
        for key in node.keys:
            self.expression(key)
        if base and base[0] == "type" and base[1] and base[1][0] == "named":
            shapes = tuple(self.shape(key) for key in node.keys)
            return ("type", ("named", base[1][1], shapes))
        if base and base[0] == "func":
            node.aim = node.base.aim
            return base
        under = self.world.under(self.library_entry(strip(base)))
        if under and under[0] == "list":
            return under[1]
        if under and under[0] == "map":
            return under[2]
        if under and under[0] == "library":
            return under
        return ("basic", "byte") if under == STRING else None

    def x_Slice(self, node, _):
        kind = self.expression(node.base)
        for entry in node.parts:
            self.expression(entry)
        return kind

    def x_Assert(self, node, _):
        self.expression(node.base)
        return self.shape(node.shape) if node.shape is not None else node.base.type

    def x_Unary(self, node, _):
        kind = self.expression(node.value)
        if node.operator == "&":
            return ("pointer", kind) if kind else None
        if node.operator == "*":
            if kind and kind[0] == "type":
                return ("type", ("pointer", kind[1]))
            return kind[1] if kind and kind[0] == "pointer" else kind
        if node.operator == "<-":
            under = self.world.under(kind)
            return under[1] if under and under[0] == "chan" else None
        return BOOLEAN if node.operator == "!" else kind

    def x_Binary(self, node, _):
        kinds = [self.expression(item) for item in node.items]
        if node.operator in ("==", "!=", "<", "<=", ">", ">=", "&&", "||"):
            return BOOLEAN
        return next((kind for kind in kinds if kind and kind != INTEGER), kinds[0])

    def x_Composite(self, node, wanted):
        kind = self.shape(node.shape) if node.shape is not None else strip(wanted)
        if isinstance(node.shape, go.StructOf):
            kind = ("struct", self.source, node.shape)
        under = self.world.under(self.library_entry(kind))
        inner = key_kind = None
        fields = ()
        if under and under[0] == "list":
            inner = under[1]
        elif under and under[0] == "map":
            key_kind, inner = under[1], under[2]
        elif under and under[0] == "struct":
            fields = [entry[0] for entry in under[2].fields]
        for index, (key, value) in enumerate(node.rows):
            named = isinstance(key, go.Ident) and not (
                under and under[0] in ("list", "map")
            )
            if key is not None and not named:
                self.expression(key, key_kind)
            expected = inner
            if named or fields and index < len(fields):
                label = key.name if named else fields[index]
                found = self.world.lookup(kind, label) if label else None
                expected = found[2] if found else None
            self.expression(value, expected)
        return kind

    def x_Closure(self, node, wanted):
        signature = self.world.shape(node.shape, self.source, self.hidden)
        self.scopes.append({})
        start = self.count
        self.body(node.shape, signature, node.body)
        node.aim = start + 1, self.count
        self.scopes.pop()
        return signature

    def x_shape(self, node, _):
        return ("type", self.shape(node))

    x_ListOf = x_MapOf = x_ChanOf = x_FuncOf = x_StructOf = x_InterfaceOf = x_shape


ERROR_METHOD = ("func", (), (STRING,), False)


def match(shape, kind, known):
    """Learn type parameters by comparing a written type with a real one."""
    if not shape or not kind:
        return
    if shape[0] == "parameter":
        known.setdefault(shape[1], kind)
    elif shape[0] == kind[0] and shape[0] in ("pointer", "list", "chan", "map"):
        for left, right in zip(shape[1:], kind[1:], strict=False):
            match(left, right, known)


def resolve(world, function):
    """Fill in the nodes of one function. Returns the Names with its numbers."""
    names = Names(world, world.source(function))
    names.function(function)
    return names
