"""Where a name comes from, across the files of one project.

read notes what one file defines, imports and exports. Names then follows a name from
file to file until it reaches a definition of this project or a library. Paths are only
compared with the list of files that were read, so nothing outside is ever reached.
"""

import json
import posixpath
import re
import sys
from dataclasses import dataclass, field

from .crypto_flow import (
    Assign,
    Attr,
    Block,
    Branch,
    Call,
    Class,
    Const,
    Function,
    Import,
    Name,
    Other,
    Table,
    Try,
    Typed,
)
from .crypto_javascript_reader import TypeImport
from .weakness_code import LINK, PYTHON, Decorated, Export, is_exports, names

NAME = "names"
SETTINGS = re.compile(r"(?:package|[jt]sconfig(?:\.[\w.-]+)?)\.json")
ENDINGS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
MAX_HOPS = 20
MAX_NAME = 1000
MAX_ALIASES = 200
MAX_TOTAL = 1000  # aliases of all files, because an import looks at many of them
MAX_BASES = 8  # tsconfig files that extend each other
# Comments and commas at the end, which JSON does not have but tsconfig files do.
COMMENTS = re.compile(r'("(?:[^"\\]|\\.)*+"?)|//[^\n]*|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z)')
COMMAS = re.compile(r'("(?:[^"\\]|\\.)*+"?)|,(?=\s*[}\]])')


@dataclass(slots=True, frozen=True)
class Target:
    """path and name of a definition in this project, or path None and the full name in
    a library, such as flask.request or express.Router. ".default" is left out.

    name is empty for a whole module. line is 0 if the place is not known.
    """

    path: str | None
    name: str
    line: int = 0


@dataclass(slots=True)
class Module:
    """What one file says about names.

    defined: {name: line}, with Class.method for methods. imported: {name: (module,
    name in it)}. exported: {name: (local name, module or None)}. stars: modules of
    which every name is visible, and passed: those of which every name is exported.
    """

    language: str
    defined: dict = field(default_factory=dict)
    imported: dict = field(default_factory=dict)
    exported: dict = field(default_factory=dict)
    stars: list = field(default_factory=list)
    passed: list = field(default_factory=list)
    whole: bool = False  # module.exports is one value
    types: dict = field(default_factory=dict)  # imported as a type only
    itself: set = field(default_factory=set)  # const x = module.exports


@dataclass(slots=True)
class Settings:
    """base: folder that names start from. aliases: {pattern: [paths]}. package: name.

    extends: other settings files. offers: {pattern: [paths]} of "exports" in a
    package.json, and inner the same for "imports". needs: {package: version} there.
    """

    base: str | None = None
    aliases: dict = field(default_factory=dict)
    package: str | None = None
    extends: tuple = ()
    offers: dict = field(default_factory=dict)
    inner: dict = field(default_factory=dict)
    needs: dict = field(default_factory=dict)


def wants(path, head):
    return bool(SETTINGS.fullmatch(path.rpartition("/")[2]))


def read(file):
    if file.language is None:
        return _settings(file)
    if file.language in LINK:
        return None
    code = file.code()
    found = Module(file.language)
    _statements(found, code.body, "")
    if code.language == PYTHON:
        _inner(found, code.body)
    return found


def _inner(found, body):
    """Imports inside functions. They count for the whole file, after its own names."""
    waiting = [(node, False) for node in reversed(body)]
    while waiting:
        node, inside = waiting.pop()
        if isinstance(node, Import):
            if inside and node.name not in found.defined:
                _imported(found, node)
            continue
        items = []
        if isinstance(node, Decorated):
            items = [node.item]
        elif isinstance(node, (Function, Class)):
            items, inside = node.body, inside or isinstance(node, Function)
        elif isinstance(node, Block):
            items = node.body
        elif isinstance(node, Other):
            items = node.items
        elif isinstance(node, Branch):
            items = [item for path in node.paths for item in path]
        elif isinstance(node, Try):
            parts = [node.body, *node.handlers, node.orelse, node.last]
            items = [item for part in parts for item in part]
        waiting += [(item, inside) for item in reversed(items)]


def _settings(file):
    try:
        text = file.text()
        for extra in (COMMENTS, COMMAS):
            text = extra.sub(lambda m: m[1] or " ", text)
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    if file.path.endswith("package.json"):
        name = data.get("name")
        offers, inner = _offered(data.get("exports")), _offered(data.get("imports"))
        needs = data.get("dependencies")
        needs = [*needs.items()][:MAX_ALIASES] if isinstance(needs, dict) else ()
        needs = {name: text for name, text in needs if isinstance(text, str)}
        if not isinstance(name, str) and not inner and not needs:
            return None
        name = name if isinstance(name, str) else ""
        return Settings(package=name, offers=offers, inner=inner, needs=needs)
    options = data.get("compilerOptions")
    options = options if isinstance(options, dict) else {}
    base, paths = options.get("baseUrl"), options.get("paths")
    aliases = {}
    for key, values in (
        [*paths.items()][:MAX_ALIASES] if isinstance(paths, dict) else ()
    ):
        if isinstance(values, list):
            aliases[key] = [v for v in values[:8] if isinstance(v, str)]
    more = data.get("extends")
    more = [more] if isinstance(more, str) else more if isinstance(more, list) else []
    more = tuple(m for m in more[:MAX_BASES] if isinstance(m, str))
    return Settings(base if isinstance(base, str) else None, aliases, extends=more)


def _offered(value):
    """The files behind each name in "exports" or "imports", for every condition."""
    if isinstance(value, dict) and all(str(k).startswith((".", "#")) for k in value):
        pairs = [*value.items()][:MAX_ALIASES]
    else:
        pairs = [(".", value)]
    found = {}
    for key, inner in pairs:
        waiting, places = [inner], []
        while waiting and len(places) < 8:
            item = waiting.pop(0)
            if isinstance(item, str):
                places.append(item)
            elif isinstance(item, (dict, list)):
                items = item.values() if isinstance(item, dict) else item
                waiting += [*items][:8]
        if places:
            found[key] = places
    return found


def _statements(found, body, prefix):
    waiting = [*reversed(body)]
    while waiting:
        node = waiting.pop()
        if isinstance(node, Decorated):
            node = node.item
        if isinstance(node, (Function, Class)):
            if node.name:
                found.defined.setdefault(prefix + node.name, node.line or 1)
                if isinstance(node, Class) and not prefix:
                    _statements(found, node.body, node.name + ".")
        elif isinstance(node, Import):
            _imported(found, node)
        elif isinstance(node, TypeImport):
            module, dot, name = node.target.rpartition(".")
            found.types.setdefault(node.name, (module, name))
        elif isinstance(node, Export):
            _exported(found, node, waiting)
        elif isinstance(node, Assign):
            _assigned(found, node, prefix)
            if isinstance(node.value, Assign):
                waiting.append(node.value)
        elif isinstance(node, (Block, Other)):
            waiting += reversed(node.body if isinstance(node, Block) else node.items)
        elif isinstance(node, Branch):
            for path in reversed(node.paths):
                waiting += reversed(path)
        elif isinstance(node, Try):
            parts = [node.body, *node.handlers, node.orelse, node.last]
            waiting += reversed([item for part in parts for item in part])


def _imported(found, node):
    if found.language == PYTHON:
        # "import a.b" makes a known, and "import a.b as c" makes c stand for a.b.
        if node.name is None:
            found.stars.append(node.full)
        elif node.target == node.full or node.full.startswith(node.target + "."):
            found.imported.setdefault(node.name, (node.target, ""))
        else:
            name = node.target.rpartition(".")[2]
            found.imported.setdefault(node.name, (node.full, name))
    elif node.name and " " not in node.name:
        name = node.target[len(node.full) :].removeprefix(".")
        found.imported.setdefault(node.name, (node.full, name))


def _exported(found, node, waiting):
    if node.name == "*" and node.target:
        found.passed.append(node.target)
        return
    value = node.value.item if isinstance(node.value, Decorated) else node.value
    local = node.local
    if value is not None:
        local = value.name if isinstance(value, (Name, Function, Class)) else None
        if not local:
            local = node.name
            found.defined.setdefault(local, value.line or node.line or 1)
            if isinstance(value, Class):
                _statements(found, value.body, local + ".")
        waiting.append(value)
    found.exported.setdefault(node.name, (local or node.name, node.target))


def required(node):
    """The module of require("x") or await import("x"), or None."""
    if isinstance(node, Typed):
        node = node.value
    if isinstance(node, Call) and isinstance(node.func, Name) and len(node.args) == 1:
        if node.func.name in ("require", "import") and isinstance(node.args[0], Const):
            value = node.args[0].value
            return value if isinstance(value, str) else None
    return None


def _assigned(found, node, prefix):
    target, value = node.target, node.value
    if found.language != PYTHON:
        module, inner = required(value), ""
        if module is None and isinstance(value, Attr):
            module, inner = required(value.base), value.name
        if module is not None:
            if isinstance(target, Name):
                found.imported.setdefault(target.name, (module, inner))
            elif isinstance(target, Table):
                for key, item in target.pairs:
                    if isinstance(key, Const) and isinstance(item, Name):
                        path = f"{inner}.{key.value}" if inner else str(key.value)
                        found.imported.setdefault(item.name, (module, path))
            if not isinstance(target, Attr):
                return
        if isinstance(target, Name) and not prefix and is_exports(value):
            found.itself.add(target.name)
        if isinstance(target, Attr) and _common(found, target, value, module):
            return
    if isinstance(target, Attr) and isinstance(target.base, Name):
        if isinstance(value, Function) and target.base.name in found.defined:
            name = f"{target.base.name}.{target.name}"
            found.defined.setdefault(name, target.line or 1)
        return
    for name in names(target):
        found.defined.setdefault(prefix + name, node.line or _line(target))


def _line(node):
    return getattr(node, "line", 0) or 1


def _common(found, target, value, module):
    """module.exports = x, module.exports.x = y and exports.x = y."""
    base = target.base
    whole = isinstance(base, Name) and (base.name, target.name) == ("module", "exports")
    part = isinstance(base, Name) and base.name in ("exports", *found.itself)
    part = part or (
        isinstance(base, Attr)
        and isinstance(base.base, Name)
        and (base.base.name, base.name) == ("module", "exports")
    )
    if not whole and not part:
        return False
    if whole and module is not None:
        found.whole = True
        found.passed.append(module)
        found.exported.setdefault("default", ("default", module))
        return True
    if whole and isinstance(value, Table):
        for key, item in value.pairs:
            if isinstance(key, Const) and isinstance(key.value, str):
                _named(found, key.value, item)
        return True
    found.whole = found.whole or whole
    _named(found, "default" if whole else target.name, value)
    return True


def _named(found, name, value):
    if isinstance(value, Name):
        found.exported.setdefault(name, (value.name, None))
        return
    if isinstance(value, (Function, Class)) and value.name:
        found.defined.setdefault(value.name, _line(value))
        found.exported.setdefault(name, (value.name, None))
        return
    found.defined.setdefault(name, _line(value))
    found.exported.setdefault(name, (name, None))


# A file with such a name and without what is asked for is not the one that is meant.
LIBRARIES = sys.stdlib_module_names | frozenset(
    ("django", "fastapi", "flask", "starlette", "sqlalchemy", "requests", "httpx")
)
# No file of a project can take the place of these when it runs.
FIXED_PYTHON = frozenset(("builtins", "io", "os", "sys"))
FIXED_NODE = frozenset(
    "assert async_hooks buffer child_process cluster console crypto dgram dns events fs "
    "http http2 https inspector module net os path perf_hooks process querystring readline "
    "repl stream timers tls tty url util v8 vm worker_threads zlib".split()
)


def _library(module, name):
    module = module.removeprefix("node:")
    parts = [p for p in name.split(".") if p and p != "default"]
    return Target(None, ".".join([module, *parts]))


class Names:
    """facts: what read returned, by path."""

    def __init__(self, facts):
        self.modules = {p: f for p, f in facts.items() if isinstance(f, Module)}
        self.settings, self.packages, self.offers, self.inner = {}, {}, {}, {}
        self.needs = {}
        configs = {p: f for p, f in facts.items() if isinstance(f, Settings)}
        for path, found in configs.items():
            folder = posixpath.dirname(path)
            if found.package is None:
                continue
            if found.package:
                self.packages.setdefault(found.package, folder)
            self.offers[folder], self.inner[folder] = found.offers, found.inner
            self.needs[folder] = found.needs
        # tsconfig.json comes first, then others next to it, such as tsconfig.app.json.
        left, self.left = MAX_TOTAL, []  # and settings that were not used
        for path in sorted(configs, key=lambda p: (len(p), p)):
            if configs[path].package is None:
                known = self.settings.setdefault(posixpath.dirname(path), [])
                more = self._extended(configs, path)
                left -= 1 + sum(len(found.aliases) for _, found in more)
                if left < 0:
                    self.left.append(path)
                else:
                    known += more
        self.found = {}

    def resolve(self, path, name):
        """The Target of a.b.c as it is written in the file, or None.

        None means that the file neither defines nor imports it: a parameter, a local
        name of a function, or a name that the language has by itself.
        """
        if len(name) > MAX_NAME:
            return None
        key = path, name
        if key not in self.found:
            self.asked = set()
            self.found[key] = self._resolve(path, name, 0)
        return self.found[key]

    def _again(self, hops, *question):
        """Whether this was asked before on the way of one name. Then it found nothing."""
        if not hops:
            self.asked = set()
        if question in self.asked:
            return True
        self.asked.add(question)
        return False

    def _resolve(self, path, name, hops):
        module = self.modules.get(path)
        if module is None or hops > MAX_HOPS:
            return None
        if hops and self._again(hops, path, name):
            return None
        first, _, rest = name.partition(".")
        if first in module.imported:
            source, inner = module.imported[first]
            wanted = ".".join(part for part in (inner, rest) if part)
            return self.member(path, source, wanted, hops + 1)
        if first in module.defined:
            return self._own(path, module, name)
        if first in module.types:
            source, inner = module.types[first]
            wanted = ".".join(part for part in (inner, rest) if part)
            return self.member(path, source, wanted, hops + 1)
        for source in module.stars:
            if self.locate(path, source) is not None:
                found = self.member(path, source, name, hops + 1)
                if found is not None and found.line:
                    return found
        return None

    def _extended(self, configs, path):
        """(folder, Settings) of a tsconfig file, and of those that it extends."""
        found, waiting, seen = [], [path], set()
        while waiting and len(seen) < MAX_BASES:
            path = waiting.pop(0)
            if path in seen or path not in configs:
                continue
            seen.add(path)
            folder, settings = posixpath.dirname(path), configs[path]
            if settings.aliases or settings.base:
                found.append((folder, settings))
            for more in settings.extends:
                if more.startswith("."):
                    start = posixpath.normpath(posixpath.join(folder, more))
                else:
                    name = next(
                        (n for n in self.packages if more.startswith(n + "/")), None
                    )
                    if name is None:
                        continue
                    start = self.packages[name] + more[len(name) :]
                waiting += [start, start + ".json", start + "/tsconfig.json"]
        return found

    @staticmethod
    def _own(path, module, name):
        known = name
        while known not in module.defined:
            known = known.rpartition(".")[0]
        return Target(path, name, module.defined[known])

    def member(self, path, source, name, hops=0):
        """A name of a module, as the file at path would import it."""
        if hops > MAX_HOPS or len(source) + len(name) > MAX_NAME:
            return None
        if self._again(hops, path, source, name):
            return None
        module = self.modules.get(path)
        if module is not None and module.language == PYTHON:
            return self._python(path, source, name, hops)
        if source.removeprefix("node:").partition("/")[0] in FIXED_NODE:
            return _library(source, name)
        place = self.locate(path, source)
        if place is None:
            return None if source.startswith(".") else _library(source, name)
        return self.exported(place, name, hops)

    def exported(self, path, name, hops=0):
        """A name that other files get from this JavaScript file."""
        module = self.modules.get(path)
        if module is None or hops > MAX_HOPS:
            return None
        if self._again(hops, path, name, "exported"):
            return None
        first, _, rest = name.partition(".")
        if not first:
            only = module.exported.get("default")
            if module.whole and only:
                return self.exported(path, "default", hops + 1)
            return Target(path, "", 1)
        if first in module.exported:
            local, source = module.exported[first]
            if source is not None:
                wanted = "" if local == "*" else local
                wanted = ".".join(part for part in (wanted, rest) if part)
                return self.member(path, source, wanted, hops + 1)
            found = self._resolve(path, f"{local}.{rest}" if rest else local, hops + 1)
            if found is not None:
                return found
        for source in module.passed:
            if first != "default" and self.locate(path, source) is not None:
                found = self.member(path, source, name, hops + 1)
                if found is not None:
                    return found
        if first == "default":
            # require() gives the whole module, and so does a default of CommonJS.
            return self.exported(path, rest, hops + 1) if rest else Target(path, "", 1)
        return None

    def _python(self, path, source, name, hops):
        whole = (
            f"{source}.{name}" if name and not source.endswith(".") else source + name
        )
        level = len(whole) - len(whole.lstrip("."))
        parts = whole[level:].split(".") if whole[level:] else []
        if not level and parts and parts[0] in FIXED_PYTHON:
            return Target(None, whole)
        for size in range(len(parts), -1 if level else 0, -1):
            place = self.locate(path, "." * level + ".".join(parts[:size]))
            if place is None:
                continue
            rest = ".".join(parts[size:])
            if not rest:
                return Target(place, "", 1)
            found = self._resolve(place, rest, hops + 1)
            if found is not None or level or size > 1 or parts[0] not in LIBRARIES:
                return found
        return None if level else Target(None, whole)

    def locate(self, path, source):
        """The file of a module as the file at path names it, or None."""
        if len(source) > MAX_NAME:
            return None
        key = path, source, None
        if key not in self.found:
            module = self.modules.get(path)
            python = module is not None and module.language == PYTHON
            find = self._python_file if python else self._script_file
            self.found[key] = find(posixpath.dirname(path), source)
        return self.found[key]

    def _python_file(self, folder, source):
        level = len(source) - len(source.lstrip("."))
        inner = source[level:].replace(".", "/")
        if level:
            for _ in range(level - 1):
                folder = posixpath.dirname(folder)
            return self._python_at(posixpath.join(folder, inner) if inner else folder)
        while inner:
            for start in (folder, posixpath.join(folder, "src")):
                found = self._python_at(posixpath.join(start, inner))
                if found:
                    return found
            if not folder:
                break
            folder = posixpath.dirname(folder)
        return None

    def _python_at(self, start):
        start = start.removeprefix("/")
        # Python takes the package if there is also a file of that name.
        places = (f"{start}/__init__.py" if start else "__init__.py", f"{start}.py")
        return next((p for p in places if p in self.modules), None)

    def _script_file(self, folder, source):
        if source.startswith("."):
            return self._script_at(posixpath.join(folder, source))
        here = folder
        while True:
            for start, settings in self.settings.get(here, ()):
                found = self._aliased(start, settings, source)
                if found:
                    return found
            if source.startswith("#") and here in self.inner:
                return self._offered(here, self.inner[here], source)
            if not here:
                break
            here = posixpath.dirname(here)
        for size in range(source.count("/") + 1, 0, -1):
            name = "/".join(source.split("/")[:size])
            if name in self.packages:
                inner = source[len(name) + 1 :]
                start = self.packages[name]
                wanted = "./" + inner if inner else "."
                found = self._offered(start, self.offers[start], wanted)
                if found:
                    return found
                for place in ("src", "", "lib"):
                    found = self._script_at(posixpath.join(start, place, inner))
                    if found:
                        return found
        if source.startswith(("@/", "~/")):
            here = folder
            while True:
                for start in (here, posixpath.join(here, "src")):
                    found = self._script_at(posixpath.join(start, source[2:]))
                    if found:
                        return found
                if not here:
                    break
                here = posixpath.dirname(here)
        return None

    @staticmethod
    def _fitting(patterns, source):
        """The places for a name, with what the star stands for."""
        for pattern, places in patterns.items():
            start, star, end = pattern.partition("*")
            if star:
                inner = source[len(start) : len(source) - len(end)]
                fits = source.startswith(start) and source.endswith(end)
                fits = fits and len(source) >= len(start) + len(end)
            else:
                inner, fits = "", source == pattern
            for place in places if fits else ():
                yield place.replace("*", inner)

    def _offered(self, folder, patterns, source):
        """A file that a package names. What is built is looked for in its source."""
        for place in self._fitting(patterns, source):
            place = place.removeprefix("./")
            first, _, rest = place.partition("/")
            places = [place]
            if first in ("dist", "build", "lib", "out"):
                places += ["src/" + rest, rest]
            for place in places:
                stem = place.removesuffix(".d.ts") if place.endswith(".d.ts") else place
                found = self._script_at(posixpath.join(folder, stem))
                if found:
                    return found
        return None

    def _aliased(self, folder, settings, source):
        base = posixpath.join(folder, settings.base or "")
        for place in self._fitting(settings.aliases, source):
            found = self._script_at(posixpath.join(base, place))
            if found:
                return found
        return self._script_at(posixpath.join(base, source)) if settings.base else None

    def _script_at(self, start):
        start = posixpath.normpath(start or ".")
        if start.startswith(("..", "/")):
            return None
        start = "" if start == "." else start
        known = self.modules
        if start in known:
            return start
        stem, dot, ending = start.rpartition(".")
        if dot and ending in ("js", "jsx", "mjs", "cjs"):
            swapped = [f"{stem}.{ending.replace('js', 'ts')}", f"{stem}.tsx"]
            found = next((p for p in swapped if p in known), None)
            if found:
                return found
        if start:
            found = next((start + e for e in ENDINGS if start + e in known), None)
            if found:
                return found
        index = f"{start}/index" if start else "index"
        return next((index + e for e in ENDINGS if index + e in known), None)
